"""Persist authorization with peer preparation and retain routes on regeneration."""
from uuid import UUID
import single_user_contract as contract


def from_job(job, max_rules):
    payload = job.get("payload") or {}
    if "single_user_policy" not in payload:
        return None
    if payload.get("request_source") != "single_user_api":
        raise RuntimeError("Invalid single-user policy source")
    UUID(str(payload.get("actor_console_user_id")))
    return contract.policy(payload["single_user_policy"], max_rules)


def persist(cursor, job, peer_id, policy, *, retry=False):
    if policy is None:
        return
    if retry:
        cursor.execute("""SELECT id, policy_name, tunnel_mode, default_action
            FROM zvpn.access_policies WHERE peer_id=%s AND enabled=true""", (peer_id,))
        existing = cursor.fetchall()
        if len(existing) != 1 or any(existing[0][name] != policy[name]
                for name in ("policy_name", "tunnel_mode", "default_action")):
            raise RuntimeError("Prepared single-user policy changed or is missing")
        cursor.execute("""SELECT priority,destination_type,destination_value,protocol,
            port_start,port_end,action,enabled FROM zvpn.policy_rules
            WHERE policy_id=%s ORDER BY priority,id""", (existing[0]["id"],))
        rules = cursor.fetchall()
        # Compare as multisets, preserving duplicate rules while ignoring SQL ordering.
        import json
        encode = lambda row: json.dumps(dict(row), sort_keys=True)
        if sorted(map(encode, rules)) != sorted(map(encode, policy["rules"])):
            raise RuntimeError("Prepared single-user policy rules changed")
        return
    cursor.execute("""INSERT INTO zvpn.access_policies
        (peer_id,policy_name,tunnel_mode,default_action,enabled,created_by)
        VALUES (%s,%s,%s,%s,true,%s) RETURNING id""",
        (peer_id, policy["policy_name"], policy["tunnel_mode"], policy["default_action"],
         job["payload"]["actor_console_user_id"]))
    policy_id = cursor.fetchone()["id"]
    for rule in policy["rules"]:
        cursor.execute("""INSERT INTO zvpn.policy_rules
            (policy_id,priority,destination_type,destination_value,protocol,
             port_start,port_end,action,enabled)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,true)""",
            (policy_id, rule["priority"], rule["destination_type"], rule["destination_value"],
             rule["protocol"], rule["port_start"], rule["port_end"], rule["action"]))


def regeneration_routes(cursor, peer_id):
    cursor.execute("""SELECT desired_config FROM zvpn.config_revisions
        WHERE resource_type='vpn_peer' AND resource_id=%s
        ORDER BY revision_number DESC LIMIT 1""", (peer_id,))
    row = cursor.fetchone()
    if row is None:
        return None
    config = row["desired_config"]
    if not isinstance(config, dict):
        raise RuntimeError("Invalid desired configuration")
    if config.get("client_routes_source") != "single_user_policy":
        return None
    return contract.routes(config.get("client_allowed_ips"))
