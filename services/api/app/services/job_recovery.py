"""Sanitized recovery status and explicit successor retries, no WireGuard calls."""
import copy
from app.db import get_connection
from app.services.admin_common import audit_event
from app.services.job_lock import lock_lifecycle
from psycopg.types.json import Jsonb

PERMISSIONS = {
    "vpn_peer.policy": "policy.manage",
    "vpn_peer.provision": "vpn_user.bulk_create",
    "vpn_peer.deprovision": "vpn_user.bulk_delete",
    "vpn_peer.enable": "vpn_user.bulk_enable",
    "vpn_peer.disable": "vpn_user.bulk_disable",
    "vpn_peer.regenerate": "peer.regenerate_credentials",
}


class RecoveryNotFound(Exception):
    pass


class RecoveryConflict(Exception):
    pass


class RecoveryDenied(Exception):
    pass


def get_job(job_id):
    with get_connection() as connection, connection.cursor() as cursor:
        cursor.execute("""SELECT id, job_type, resource_type, resource_id, status,
            attempts, max_attempts, available_at, started_at, finished_at, created_at,
            updated_at, payload->'_recovery'->>'classification' AS classification,
            payload->'_recovery'->>'phase' AS phase
            FROM zvpn.controller_jobs WHERE id=%s""", (job_id,))
        row = cursor.fetchone()
        if not row:
            raise RecoveryNotFound("Controller job not found")
        return dict(row)


def retry_job(job_id, *, permissions, actor_console_user_id, source_ip=None):
    with get_connection() as connection, connection.transaction(), connection.cursor() as cursor:
        lock_lifecycle(cursor, RecoveryConflict)
        # The shared advisory lock serializes retry against workers/API producers;
        # do not grant API UPDATE privileges on historical controller jobs.
        cursor.execute("""SELECT id,job_type,resource_type,resource_id,payload,status,
            max_attempts FROM zvpn.controller_jobs WHERE id=%s""", (job_id,))
        previous = cursor.fetchone()
        if not previous:
            raise RecoveryNotFound("Controller job not found")
        permission = PERMISSIONS.get(previous["job_type"])
        if not permission or permission not in permissions:
            raise RecoveryDenied("Permission denied")
        if previous["status"] != "failed":
            raise RecoveryConflict("Only failed jobs may be retried")
        cursor.execute("""SELECT id FROM zvpn.controller_jobs
            WHERE payload->>'manual_retry_of_job_id'=%s
            AND status IN ('pending','running') LIMIT 1""", (str(job_id),))
        existing = cursor.fetchone()
        if existing:
            return {"job_id": existing["id"], "idempotent": True}
        payload = copy.deepcopy(previous["payload"] or {})
        # Preserve prepared public intent; do not erase an ambiguous send marker.
        meta = payload.setdefault("_recovery", {})
        meta.pop("owner", None)
        meta.update(version=1, classification="recovering", phase="manual_verify")
        payload.update(manual_retry=True, manual_retry_of_job_id=str(job_id))
        item_id, row_id = payload.get("bulk_operation_item_id"), payload.get("import_row_id")
        if item_id:
            cursor.execute("""SELECT status,controller_job_id FROM zvpn.bulk_operation_items
                WHERE id=%s FOR UPDATE""", (item_id,))
            item = cursor.fetchone()
            if not item or item["status"] != "failed" or str(item["controller_job_id"]) != str(job_id):
                raise RecoveryConflict("Bulk item is no longer retryable")
        if row_id:
            cursor.execute("""SELECT provisioning_status,controller_job_id
                FROM zvpn.bulk_user_import_rows WHERE id=%s FOR UPDATE""", (row_id,))
            row = cursor.fetchone()
            if not row or row["provisioning_status"] != "failed" or str(row["controller_job_id"]) != str(job_id):
                raise RecoveryConflict("Import row is no longer retryable")
        if previous["job_type"] not in ("vpn_peer.regenerate", "vpn_peer.policy") and not item_id and not row_id:
            raise RecoveryConflict("Missing lifecycle linkage")
        # Prevent cross-type overlap for the target user, including replacements.
        user_id = payload.get("vpn_user_id") or meta.get("prepared", {}).get("vpn_user_id")
        if not user_id and previous["resource_type"] == "vpn_user":
            user_id = previous["resource_id"]
        if not user_id:
            cursor.execute("SELECT vpn_user_id FROM zvpn.vpn_peers WHERE id=%s", (previous["resource_id"],))
            peer = cursor.fetchone()
            if not peer:
                raise RecoveryConflict("Lifecycle object missing")
            user_id = peer["vpn_user_id"]
        cursor.execute("""SELECT j.id FROM zvpn.controller_jobs j
            LEFT JOIN zvpn.vpn_peers p ON j.resource_type='vpn_peer' AND p.id=j.resource_id
            WHERE j.status IN ('pending','running')
            AND (j.resource_type='vpn_user' AND j.resource_id=%s OR p.vpn_user_id=%s)
            LIMIT 1""", (user_id, user_id))
        if cursor.fetchone():
            raise RecoveryConflict("User has an unfinished lifecycle operation")
        cursor.execute("""INSERT INTO zvpn.controller_jobs
            (job_type,resource_type,resource_id,payload,status,max_attempts)
            VALUES (%s,%s,%s,%s,'pending',%s) RETURNING id""",
            (previous["job_type"],previous["resource_type"],previous["resource_id"],
             Jsonb(payload),previous["max_attempts"]))
        new_id = cursor.fetchone()["id"]
        if item_id:
            cursor.execute("""UPDATE zvpn.bulk_operation_items SET controller_job_id=%s,
                status='queued',error_message=NULL,completed_at=NULL WHERE id=%s""", (new_id,item_id))
            cursor.execute("""UPDATE zvpn.bulk_operations SET status='processing',
                completed_at=NULL,failure_reason=NULL WHERE id=%s""", (payload["bulk_operation_id"],))
        if row_id:
            cursor.execute("""UPDATE zvpn.bulk_user_import_rows SET controller_job_id=%s,
                provisioning_status='queued' WHERE id=%s""", (new_id,row_id))
            cursor.execute("""UPDATE zvpn.bulk_user_imports SET status='processing',
                completed_at=NULL,failure_reason=NULL WHERE id=%s""", (payload["import_id"],))
        audit_event(cursor, actor_console_user_id=actor_console_user_id,
            source_ip=source_ip, action="controller.recovery.manual_retry",
            resource_type="controller_job",resource_id=new_id,
            details={"previous_job_id": str(job_id), "job_type": previous["job_type"]})
        return {"job_id": new_id, "previous_job_id": job_id, "status": "pending", "idempotent": False}


def import_counts(import_id):
    with get_connection() as connection, connection.cursor() as cursor:
        cursor.execute("""SELECT COUNT(r.id) AS total,
            COUNT(r.id) FILTER (WHERE r.provisioning_status IN ('provisioned','deleted')) AS completed,
            COUNT(r.id) FILTER (WHERE r.provisioning_status='failed') AS failed,
            COUNT(r.id) FILTER (WHERE r.provisioning_status IN ('not_started','queued','processing')
                AND COALESCE(j.payload->'_recovery'->>'classification','')<>'recovering') AS pending,
            COUNT(r.id) FILTER (WHERE r.provisioning_status IN ('queued','processing')
                AND j.payload->'_recovery'->>'classification'='recovering') AS recovering,
            COUNT(r.id) FILTER (WHERE r.provisioning_status='failed'
                AND j.payload->'_recovery'->>'classification' IN ('manual','exhausted')) AS manual_intervention
            FROM zvpn.bulk_user_import_rows r LEFT JOIN zvpn.controller_jobs j ON j.id=r.controller_job_id
            WHERE r.import_id=%s""", (import_id,))
        return dict(cursor.fetchone())
