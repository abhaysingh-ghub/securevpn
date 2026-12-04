"""Interrupted job recovery. No secret payloads are persisted or logged here.

Database status remains backward compatible. _recovery is a versioned, reserved
payload object. Session advisory locking intentionally retains the serial worker
architecture; API lifecycle producers use the same transaction lock.
"""
import ipaddress
import json
import time
import threading
import uuid

LOCK_KEY = 525204
STALE_SECONDS = 600
SCAN_LIMIT = 25
SCAN_SECONDS = 90
SUPPORTED = ("vpn_peer.provision", "vpn_peer.regenerate", "vpn_peer.deprovision",
             "vpn_peer.disable", "vpn_peer.enable", "vpn_peer.policy")
INTENT_FIELDS = frozenset(("peer_id", "public_key", "credential_version",
    "requested_ip", "vpn_user_id", "import_id", "import_row_id",
    "ip_allocation_id", "username", "vpn_ip", "old_public_key", "new_public_key",
    "expected_version", "target_version", "config_revision_number",
    "operation_id", "item_id"))


class NoJob(Exception):
    pass


class Superseded(Exception):
    pass


class Conflict(Exception):
    pass


def public_intent(prepared):
    if not isinstance(prepared, dict) or set(prepared) - INTENT_FIELDS:
        raise Conflict("Invalid recovery intent")
    return json.loads(json.dumps(prepared, default=str))


def live_snapshot(result):
    """Fail closed on incomplete, duplicate or malformed observation."""
    if not isinstance(result, dict) or result.get("status") != "ok":
        raise Conflict("Invalid runtime snapshot")
    rows = result.get("peers")
    if not isinstance(rows, list) or type(result.get("peer_count")) is not int:
        raise Conflict("Invalid runtime snapshot")
    if result["peer_count"] != len(rows):
        raise Conflict("Incomplete runtime snapshot")
    live = {}
    for row in rows:
        if not isinstance(row, dict):
            raise Conflict("Invalid runtime record")
        key, networks = row.get("public_key"), row.get("allowed_ips")
        if not isinstance(key, str) or not key or key in live:
            raise Conflict("Invalid runtime key")
        if not isinstance(networks, list) or any(not isinstance(x, str) for x in networks):
            raise Conflict("Invalid AllowedIPs")
        try:
            live[key] = frozenset(ipaddress.ip_network(x, strict=True) for x in networks)
        except ValueError as exc:
            raise Conflict("Invalid AllowedIPs") from exc
    return live


def classify(kind, prepared, live):
    """Return completed/safe_retry/manual using exact key AND routing intent."""
    action = kind.removeprefix("vpn_peer.")
    if action not in ("provision", "enable", "disable", "deprovision", "regenerate", "policy"):
        raise Conflict("Unsupported intent")
    key = prepared.get("public_key")
    if action == "deprovision" and key is None:
        return "completed"  # no persisted peer was ever provisioned
    ip = prepared.get("vpn_ip") or prepared.get("requested_ip")
    if not ip:
        return "completed" if action in ("disable", "deprovision") and key not in live else "manual"
    try:
        address = ipaddress.ip_address(ip)
        expected = ipaddress.ip_network(f"{address}/{address.max_prefixlen}")
    except ValueError:
        return "manual"
    relevant = {prepared.get("old_public_key"), prepared.get("new_public_key")} if action == "regenerate" else {key}
    # Broad overlapping routes are conflicts too, not only identical /32 owners.
    if any(k not in relevant and any(address in n for n in nets if n.version == address.version)
           for k, nets in live.items()):
        return "manual"
    def exact(k):
        return live.get(k) == frozenset((expected,))
    if action == "regenerate":
        old, new = prepared.get("old_public_key"), prepared.get("new_public_key")
        if not old or not new or old == new:
            return "manual"
        if old not in live and exact(new):
            return "completed"
        if new not in live and exact(old):
            return "safe_retry"
        return "manual"  # both, neither or wrong IP: never clean up automatically
    if not isinstance(key, str) or not key:
        return "manual"
    if action == "policy":
        return "completed" if exact(key) else "manual"
    if action in ("provision", "enable"):
        return "completed" if exact(key) else "safe_retry" if key not in live else "manual"
    return "completed" if key not in live else "safe_retry" if exact(key) else "manual"


def request_for(job, prepared):
    action = job["job_type"].removeprefix("vpn_peer.")
    if action == "policy":
        raise Conflict("Policy jobs use the firewall workflow, not peer mutation")
    request = {"request_id": str(job["id"])}
    if action == "regenerate":
        request.update(op="replace_peer", old_public_key=prepared["old_public_key"],
                       new_public_key=prepared["new_public_key"], vpn_ip=prepared["vpn_ip"])
    elif action in ("disable", "deprovision"):
        request.update(op="remove_peer", public_key=prepared["public_key"],
                       expected_vpn_ip=prepared.get("vpn_ip"))
    else:
        request.update(op="add_peer", public_key=prepared["public_key"],
                       vpn_ip=prepared.get("vpn_ip") or prepared["requested_ip"])
    return request


def retry_delay(attempts, unknown=False):
    return STALE_SECONDS if unknown else min(300, 30 * 2 ** min(max(attempts - 1, 0), 4))


def retryable(exc):
    return isinstance(exc, (OSError, TimeoutError, ConnectionError)) or type(exc).__name__ in (
        "OperationalError", "InterfaceError", "SerializationFailure", "DeadlockDetected", "TimeoutExpired")


def acquire(api):
    connection = api.db_connect()
    try:
        connection.autocommit = True
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_try_advisory_lock(%s) AS acquired", (LOCK_KEY,))
            if not cursor.fetchone()["acquired"]:
                connection.close()
                return None
        return connection
    except BaseException:
        connection.close()
        raise


def audit(api, cursor, event, job=None, classification=None):
    # Allowlist only: never exception messages, public/private keys or payloads.
    details = {"event": event}
    if classification is not None:
        details["classification"] = classification
    if job:
        details.update(job_type=job["job_type"], attempts=job["attempts"])
    cursor.execute("""INSERT INTO zvpn.audit_events
        (actor_type, action, resource_type, resource_id, result, details)
        VALUES ('controller', %s, 'controller_job', %s, 'success', %s)""",
        ("controller.recovery." + event, job["id"] if job else None, api.Jsonb(details)))


def assert_owner(api, cursor, job):
    lock = job.get("_lock_connection")
    if lock is None or lock.closed:
        raise Conflict("Worker ownership lost")
    # Session loss invalidates the execution fence. Never reconnect silently.
    with lock.cursor() as probe:
        probe.execute("SELECT 1")
    cursor.execute("""SELECT status, payload FROM zvpn.controller_jobs
        WHERE id=%s FOR UPDATE""", (job["id"],))
    row = cursor.fetchone()
    if not row or row["status"] != "running" or row["payload"].get("_recovery", {}).get("owner") != job["_owner"]:
        raise Conflict("Worker ownership lost")


def assert_current(api, cursor, job, prepared=None):
    """Check newer cross-type intent and current identity before send/finalize."""
    user_id = (prepared or {}).get("vpn_user_id") or job["payload"].get("vpn_user_id")
    if not user_id and job["resource_type"] == "vpn_user":
        user_id = job["resource_id"]
    if not user_id:
        cursor.execute("SELECT vpn_user_id FROM zvpn.vpn_peers WHERE id=%s", (job["resource_id"],))
        row = cursor.fetchone()
        if not row:
            raise Superseded("Lifecycle object missing")
        user_id = row["vpn_user_id"]
    cursor.execute("""SELECT 1 FROM zvpn.controller_jobs j
        WHERE j.id<>%s AND (j.created_at, j.id) >
            (SELECT created_at, id FROM zvpn.controller_jobs WHERE id=%s)
        AND j.job_type = ANY(%s)
        AND (j.resource_type='vpn_user' AND j.resource_id=%s OR
             j.resource_type='vpn_peer' AND j.resource_id IN
                 (SELECT id FROM zvpn.vpn_peers WHERE vpn_user_id=%s))
        AND j.status <> 'cancelled' LIMIT 1""", (job["id"], job["id"], list(SUPPORTED), user_id, user_id))
    if cursor.fetchone():
        raise Superseded("Newer lifecycle intent")
    cursor.execute("SELECT deleted_at FROM zvpn.vpn_users WHERE id=%s", (user_id,))
    row = cursor.fetchone()
    if not row or row["deleted_at"] is not None:
        raise Superseded("User deleted")
    if not prepared or not prepared.get("peer_id"):
        return
    cursor.execute("""SELECT p.public_key, p.credential_version, p.desired_state,
        p.deleted_at, host(a.ip_address) AS vpn_ip, a.id AS allocation_id
        FROM zvpn.vpn_peers p LEFT JOIN zvpn.vpn_ip_allocations a
          ON a.peer_id=p.id AND a.status='active'
        WHERE p.id=%s""", (prepared["peer_id"],))
    row = cursor.fetchone()
    action = job["job_type"].removeprefix("vpn_peer.")
    desired = {"disable": "disabled", "deprovision": "deleted"}.get(action, "enabled")
    key = prepared.get("old_public_key") if action == "regenerate" else prepared.get("public_key")
    version = prepared.get("expected_version", prepared.get("credential_version"))
    if not row or row["deleted_at"] is not None or row["desired_state"] != desired or row["public_key"] != key:
        raise Superseded("Peer intent changed")
    if version is not None and row["credential_version"] != version:
        raise Superseded("Credential version changed")
    ip = prepared.get("vpn_ip") or prepared.get("requested_ip")
    if ip and row["vpn_ip"] != ip:
        raise Superseded("Allocation changed")
    if action in ("provision", "regenerate"):
        target = prepared.get("target_version", prepared.get("credential_version"))
        cursor.execute("""SELECT 1 FROM zvpn.peer_one_time_credentials
            WHERE peer_id=%s AND credential_version=%s AND revoked_at IS NULL
            AND expires_at>now() AND delivered_at IS NULL""", (prepared["peer_id"], target))
        if not cursor.fetchone():
            raise Conflict("Staged credential unavailable")
    if prepared.get("ip_allocation_id") and str(row["allocation_id"]) != str(prepared["ip_allocation_id"]):
        raise Superseded("Allocation ownership changed")


def guard(api, cursor, job, prepared=None):
    assert_owner(api, cursor, job)
    assert_current(api, cursor, job, prepared)


def completed(api, cursor, job):
    cursor.execute("""UPDATE zvpn.controller_jobs SET payload=jsonb_set(payload,
        '{_recovery}', payload->'_recovery' || %s) WHERE id=%s AND status='success'""",
        (api.Jsonb({"classification": "completed", "phase": "completed"}), job["id"]))
    audit(api, cursor, "auto_recovery_completion" if job.get("_recovering") else "job_completed",
          job, "completed")


class Store:
    def __init__(self, api):
        self.api = api

    def claim(self):
        api = self.api
        lock = acquire(api)
        if lock is None:
            return None
        try:
            with lock.transaction():
                with lock.cursor() as cursor:
                    cursor.execute("""SELECT * FROM zvpn.controller_jobs
                        WHERE job_type = ANY(%s) AND available_at<=now()
                        AND (status='pending' OR status='running'
                            AND COALESCE(started_at, created_at) <= now() - interval '600 seconds')
                        ORDER BY available_at, created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED""", (list(SUPPORTED),))
                    job = cursor.fetchone()
                    if not job:
                        raise NoJob()
                    was_running = job["status"] == "running"
                    owner = str(uuid.uuid4())
                    meta = dict((job["payload"] or {}).get("_recovery", {}))
                    meta.update(version=1, owner=owner)
                    if was_running:
                        meta["classification"] = "recovering"
                        audit(api, cursor, "stale_job_detected", job)
                        audit(api, cursor, "job_reclaimed", job)
                    cursor.execute("""UPDATE zvpn.controller_jobs SET status='running',
                        attempts=LEAST(attempts+1,max_attempts), started_at=now(),
                        available_at=now()+interval '600 seconds', finished_at=NULL,
                        error_message=NULL, payload=jsonb_set(payload,'{_recovery}',%s)
                        WHERE id=%s RETURNING *""", (api.Jsonb(meta), job["id"]))
                    claimed = cursor.fetchone()
                    claimed.update(_owner=owner, _lock_connection=lock,
                                   _budget_exhausted=job["attempts"] >= job["max_attempts"],
                                   _recovering=was_running or job["attempts"] > 0 or bool(meta.get("phase")))
                    return claimed
        except NoJob:
            lock.close()
            return None
        except BaseException:
            lock.close()
            raise

    def save(self, job, prepared, phase):
        api = self.api
        intent = public_intent(prepared)
        with api.db_connect() as connection, connection.transaction(), connection.cursor() as cursor:
            guard(api, cursor, job, prepared)
            cursor.execute("""UPDATE zvpn.controller_jobs SET payload=
                jsonb_set(payload,'{_recovery}',payload->'_recovery' || %s)
                WHERE id=%s RETURNING payload""", (api.Jsonb({"prepared": intent, "phase": phase}), job["id"]))
            job["payload"] = cursor.fetchone()["payload"]
            if phase == "mutation_unknown":
                audit(api, cursor, "mutation_dispatch_intent", job, "unknown")

    def prepare(self, job):
        api = self.api
        with api.db_connect() as connection, connection.cursor() as cursor:
            guard(api, cursor, job)
        meta = job["payload"].get("_recovery", {})
        if meta.get("prepared"):
            return public_intent(meta["prepared"])
        kind = job["job_type"]
        if kind == "vpn_peer.policy":
            import policy_update
            return policy_update.prepare(api, job)
        if kind == "vpn_peer.provision":
            return api.prepare_peer(job, api.load_settings(), api.load_master_key())
        if kind == "vpn_peer.regenerate":
            return api.prepare_regeneration(job, api.load_settings(), api.load_master_key())
        if kind == "vpn_peer.deprovision":
            return api.prepare_deprovision_job(job)
        return api.prepare_selected_peer_state_job(job, kind.removeprefix("vpn_peer."))

    def verify(self, job, prepared):
        api = self.api
        with api.db_connect() as connection, connection.cursor() as cursor:
            guard(api, cursor, job, prepared)
        result = api.executor_request({"op": "list_peer_runtime", "request_id": str(job["id"]) + "-verify"})
        decision = classify(job["job_type"], prepared, live_snapshot(result))
        with api.db_connect() as connection, connection.cursor() as cursor:
            guard(api, cursor, job, prepared)
            audit(api, cursor, "live_state_verification", job, decision)
        return decision

    def mutate(self, job, prepared):
        api = self.api
        api.verify_executor(api.load_settings())  # still before mutation_unknown
        self.save(job, prepared, "mutation_unknown")  # commit BEFORE socket send
        with api.db_connect() as connection, connection.cursor() as cursor:
            guard(api, cursor, job, prepared)
        if job["job_type"] == "vpn_peer.policy":
            import policy_update
            policy_update.apply(api, job, prepared)
            return
        result = api.executor_request(request_for(job, prepared))
        allowed = {"vpn_peer.provision": ("added", "already_present"),
                   "vpn_peer.enable": ("added", "already_present"),
                   "vpn_peer.disable": ("removed", "already_absent"),
                   "vpn_peer.deprovision": ("removed", "already_absent"),
                   "vpn_peer.regenerate": ("replaced", "already_replaced")}
        if result.get("status") not in allowed[job["job_type"]]:
            raise Conflict("Unverified mutation response")

    def finish(self, job, prepared):
        api = self.api
        kind = job["job_type"]
        if kind == "vpn_peer.policy":
            import policy_update
            policy_update.finish(api, job, prepared)
        elif kind == "vpn_peer.provision":
            api.finalize_success(job, prepared)
        elif kind == "vpn_peer.regenerate":
            api.finalize_regeneration(job, prepared)
        elif kind == "vpn_peer.deprovision":
            api.finalize_deprovision_success(job, prepared)
        else:
            api.finalize_selected_peer_state_success(job, prepared, kind.removeprefix("vpn_peer."))

    def disposition(self, job, classification, terminal=False, cancelled=False, unknown=False):
        api = self.api
        status = "cancelled" if cancelled else "failed" if terminal else "pending"
        event = {"superseded": "superseded_job_skipped", "manual": "manual_intervention_required",
                 "exhausted": "retry_exhausted"}.get(classification, "retry_scheduled")
        with api.db_connect() as connection, connection.transaction(), connection.cursor() as cursor:
            assert_owner(api, cursor, job)
            cursor.execute("""UPDATE zvpn.controller_jobs SET status=%s,
                available_at=now()+(%s * interval '1 second'),
                finished_at=CASE WHEN %s THEN now() ELSE NULL END,
                error_message=%s, payload=jsonb_set(payload,'{_recovery}',
                    payload->'_recovery' || %s) WHERE id=%s""",
                (status, retry_delay(job["attempts"], unknown), terminal or cancelled,
                 "Recovery: " + classification, api.Jsonb({"classification": classification}), job["id"]))
            # Update only the item still pointing to this job; never touch successes.
            cursor.execute("""UPDATE zvpn.bulk_operation_items SET status=%s,
                error_message=%s, completed_at=CASE WHEN %s THEN now() ELSE NULL END
                WHERE controller_job_id=%s AND status NOT IN ('success','skipped','cancelled')
                RETURNING bulk_operation_id""", ("cancelled" if cancelled else "failed" if terminal else "queued",
                "Recovery: " + classification, terminal or cancelled, job["id"]))
            operations = [row["bulk_operation_id"] for row in cursor.fetchall()]
            for operation_id in operations:
                api.refresh_bulk_operation_state(cursor, operation_id)
            cursor.execute("""UPDATE zvpn.bulk_user_import_rows SET provisioning_status=%s,
                updated_at=now() WHERE controller_job_id=%s
                AND provisioning_status NOT IN ('provisioned','deleted') RETURNING import_id""",
                ("failed" if terminal or cancelled else "queued", job["id"]))
            for row in cursor.fetchall():
                api.update_import_state(cursor, row["import_id"])
            audit(api, cursor, event, job, classification)
            if unknown:
                audit(api, cursor, "ambiguous_outcome_detected", job, "unknown")
            if classification == "exhausted" and unknown:
                audit(api, cursor, "manual_intervention_required", job, classification)

    def release(self, job):
        job["_lock_connection"].close()


def run(store, job):
    """Shared engine, injectable store: deterministic tests never touch live state."""
    unknown = bool(job.get("_recovering"))
    try:
        prepared = store.prepare(job)
        store.save(job, prepared, "prepared")
        if unknown:
            decision = store.verify(job, prepared)
            if decision == "manual":
                store.disposition(job, "manual", terminal=True)
                return
            if decision == "completed":
                store.finish(job, prepared)
                return
        if job["attempts"] > job["max_attempts"] or job.get("_budget_exhausted", False):
            store.disposition(job, "exhausted", terminal=True, unknown=unknown)
            return
        if job["job_type"] == "vpn_peer.deprovision" and prepared.get("public_key") is None:
            store.finish(job, prepared)
            return
        # Everything after here may execute remotely; any exception is unknown.
        # Health/settings checks inside mutate happen before the persisted send marker.
        store.mutate(job, prepared)
        unknown = True
        store.finish(job, prepared)
    except Superseded:
        store.disposition(job, "superseded", terminal=True, cancelled=True)
    except Exception as exc:
        phase = job.get("payload", {}).get("_recovery", {}).get("phase")
        unknown = unknown or phase == "mutation_unknown"
        exhausted = job["attempts"] >= job["max_attempts"]
        if exhausted:
            store.disposition(job, "exhausted", terminal=True, unknown=unknown)
        elif unknown or retryable(exc):
            store.disposition(job, "recovering" if unknown else "safe_retry", unknown=unknown)
        else:
            store.disposition(job, "manual", terminal=True)
    finally:
        store.release(job)


def scan(api, lock=None):
    """Bounded read/metadata-only startup recovery, no WireGuard mutation."""
    lock = lock if lock is not None else acquire(api)
    if lock is None:
        return 0
    deadline = time.monotonic() + SCAN_SECONDS
    observed = 0
    try:
        with lock.cursor() as cursor:
            audit(api, cursor, "scan_started")
            cursor.execute("""SELECT * FROM zvpn.controller_jobs WHERE job_type=ANY(%s)
                AND (status='running' AND COALESCE(started_at,created_at)<=now()-interval '600 seconds'
                    OR status='pending' AND payload ? '_recovery')
                AND available_at<=now() ORDER BY available_at,id LIMIT %s""", (list(SUPPORTED), SCAN_LIMIT))
            jobs = cursor.fetchall()
        snapshot = None
        if jobs and time.monotonic() < deadline:
            try:
                snapshot = live_snapshot(api.executor_request({"op": "list_peer_runtime",
                    "request_id": "recovery-startup-" + str(uuid.uuid4())}))
            except Exception:
                pass  # unavailable observation is unknown, never empty peer set
        for job in jobs:
            if time.monotonic() >= deadline:
                break
            classification = "recovering"
            prepared = job["payload"].get("_recovery", {}).get("prepared")
            with lock.cursor() as cursor:
                try:
                    assert_current(api, cursor, job, prepared)
                    if snapshot is not None and prepared:
                        classification = classify(job["job_type"], prepared, snapshot)
                except Superseded:
                    classification = "superseded"
                except Conflict:
                    classification = "manual"
                # Informational only; normal worker re-verifies before finalization.
                if time.monotonic() >= deadline:
                    break
                cursor.execute("""UPDATE zvpn.controller_jobs SET payload=jsonb_set(payload,
                    '{_recovery}', COALESCE(payload->'_recovery','{}'::jsonb) || %s)
                    WHERE id=%s AND status IN ('pending','running')""",
                    (api.Jsonb({"version": 1, "classification": "recovering",
                               "scan_result": classification}), job["id"]))
                audit(api, cursor, "stale_job_detected", job, classification)
                if snapshot is not None and prepared:
                    audit(api, cursor, "live_state_verification", job, classification)
            observed += 1
        with lock.cursor() as cursor:
            audit(api, cursor, "scan_completed", classification="bounded")
        return observed
    finally:
        lock.close()


def reconcile(api, function):
    lock = acquire(api)
    if lock is None:
        return None
    original_request = api.executor_request
    def guarded_request(request):
        # A disconnected reconciler must not keep dispatching mutations.
        with lock.cursor() as cursor:
            cursor.execute("SELECT 1")
        return original_request(request)
    try:
        api.executor_request = guarded_request
        return function()
    finally:
        api.executor_request = original_request
        lock.close()


def start_scan(api):
    """Do not wait for a possibly stalled DB query during process startup.

    Acquire the cooperative lock before handoff so reconciliation cannot race the
    scan. A daemon performs bounded metadata work; no mutation is dispatched.
    If a DB transport stalls beyond statement_timeout, startup still proceeds;
    lock ownership intentionally prevents execution until that session resolves.
    """
    lock = acquire(api)
    if lock is None:
        return False
    def work():
        try:
            scan(api, lock=lock)
        except Exception as exc:
            api.log("Startup recovery scan deferred: " + type(exc).__name__)
    thread = threading.Thread(target=work, name="controller-recovery-scan", daemon=True)
    try:
        thread.start()
    except BaseException:
        lock.close()
        raise
    return True
