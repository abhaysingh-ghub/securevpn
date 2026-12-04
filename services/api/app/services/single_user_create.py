"""Queue one VPN user using the controller's existing import-row contract."""
import hashlib
import ipaddress
import json
from uuid import UUID

from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb
from app.db import get_connection
from app.services.admin_common import audit_event
from app.services.job_lock import lock_lifecycle
from app.services import single_user_contract as contract
from app.services.single_user_limits import POLICY_RULE_LIMIT
from app.services.vpn_connection import failover_endpoint, parse_connection


class Conflict(Exception):
    pass


def summary(row, normalized, replay):
    return {"import_id": str(row["import_id"]), "vpn_user_id": str(row["vpn_user_id"]),
            "job_id": str(row["job_id"]), "status": row["job_status"],
            "username": normalized["username"], "vpn_ip": normalized["ip_address"],
            "idempotent": replay, "policy_status": "recorded" if row["job_status"] == "success" else "pending_controller",
            "provisioned": row["job_status"] == "success",
            "mail_job_id": str(row['mail_job_id']) if row.get('mail_job_id') else None}


def queue_single_user(*, actor_console_user_id, request_id, payload, source_ip=None, send_email=False, bulk_batch_id=None):
    from app.services.access_expiry import parse_expiry, record_expiry, parse_quarterly
    from app.services.after_hours_alerts import parse_alert_setting, record_alert_setting
    alerts = parse_alert_setting(payload['after_hours_alerts']) if 'after_hours_alerts' in payload else False
    quarterly = parse_quarterly(payload['access_expiry_quarterly']) if 'access_expiry_quarterly' in payload else False
    if quarterly and not payload.get('expires_at'): raise contract.ValidationError('Quarterly selection requires an expiry')
    expiry_present = 'expires_at' in payload
    expiry = parse_expiry(payload.get('expires_at'), require_future=False)
    vpn_connection = parse_connection(payload.get('vpn_connection', 'airtel'))
    normalized = contract.request({k:v for k,v in payload.items() if k not in ('expires_at','access_expiry_quarterly','after_hours_alerts','vpn_connection')}, POLICY_RULE_LIMIT)
    if vpn_connection == 'failover':
        normalized['vpn_connection'] = vpn_connection
    if expiry_present: normalized['expires_at'] = expiry.isoformat() if expiry else None
    if 'access_expiry_quarterly' in payload: normalized['access_expiry_quarterly']=quarterly
    if alerts: normalized['after_hours_alerts']=True
    if send_email:
        from app.services.mail_jobs import ensure_mail_ready
        from app.services.mail_transport import mailbox
        ensure_mail_ready()
        mailbox(normalized['email_id'])
    actor = str(UUID(str(actor_console_user_id)))
    request_id = str(UUID(str(request_id)))
    filename = f"single-user:{actor}:{request_id}"
    digest = hashlib.sha256(json.dumps(dict(normalized, send_email=True) if send_email else normalized, sort_keys=True,
                        separators=(",", ":")).encode()).hexdigest()
    try:
        with get_connection() as connection:
            with connection.transaction():
                with connection.cursor() as cursor:
                    lock_lifecycle(cursor, Conflict)
                    cursor.execute("""SELECT i.id AS import_id, i.file_sha256,
                        r.vpn_user_id, j.id AS job_id, j.status AS job_status,
                        (SELECT m.id FROM zvpn.mail_delivery_jobs m WHERE m.creation_job_id=j.id LIMIT 1) AS mail_job_id
                        FROM zvpn.bulk_user_imports i
                        JOIN zvpn.bulk_user_import_rows r ON r.import_id=i.id
                        JOIN zvpn.controller_jobs j ON j.id=r.controller_job_id
                        WHERE i.original_filename=%s AND i.created_by=%s
                        ORDER BY i.created_at LIMIT 1""", (filename, actor))
                    previous = cursor.fetchone()
                    if previous:
                        if previous["file_sha256"].strip() != digest:
                            raise Conflict("Idempotency-Key was already used with different input")
                        return summary(previous, normalized, True)
                    config_endpoint = failover_endpoint() if vpn_connection == 'failover' else None
                    if vpn_connection == 'failover' and config_endpoint is None:
                        raise contract.ValidationError('The Azure relay endpoint is not configured.')
                    cursor.execute("""SELECT id, vpn_cidr::text AS vpn_cidr,
                        host(server_ip) AS server_ip, host(first_assignable) AS first_assignable,
                        host(last_assignable) AS last_assignable FROM zvpn.ip_pools
                        WHERE pool_name='primary-wireguard-pool' AND enabled=true""")
                    pool = cursor.fetchone()
                    if not pool:
                        raise Conflict("Enabled primary WireGuard IP pool was not found")
                    address = ipaddress.ip_address(normalized["ip_address"])
                    network = ipaddress.ip_network(pool["vpn_cidr"])
                    if (address not in network or str(address) == pool["server_ip"]
                        or address in (network.network_address, network.broadcast_address)
                        or not ipaddress.ip_address(pool["first_assignable"]) <= address
                               <= ipaddress.ip_address(pool["last_assignable"])):
                        raise contract.ValidationError("VPN IP is outside the assignable pool")
                    cursor.execute("""SELECT id FROM zvpn.vpn_users
                        WHERE deleted_at IS NULL AND lower(username)=lower(%s)""",
                        (normalized["username"],))
                    if cursor.fetchone():
                        raise Conflict("VPN username is already in use")
                    cursor.execute("""SELECT id FROM zvpn.vpn_ip_allocations
                        WHERE status='active' AND ip_address=%s::inet""", (str(address),))
                    if cursor.fetchone():
                        raise Conflict("VPN IP is already allocated or reserved")
                    cursor.execute("""INSERT INTO zvpn.bulk_user_imports
                        (original_filename,file_sha256,total_rows,valid_rows,error_rows,
                         status,created_by,validated_at,queued_at)
                        VALUES (%s,%s,1,1,0,'queued',%s,now(),now()) RETURNING id""",
                        (filename, digest, actor))
                    import_id = cursor.fetchone()["id"]
                    cursor.execute("""INSERT INTO zvpn.vpn_users
                        (username,display_name,email_id,notes,status,created_by,config_endpoint)
                        VALUES (%s,%s,%s,%s,'disabled',%s,%s) RETURNING id""",
                        (normalized["username"], normalized["actual_username"],
                         normalized["email_id"], normalized["remark"], actor, config_endpoint))
                    user_id = cursor.fetchone()["id"]
                    if expiry is not None: record_expiry(cursor,user_id,expiry,actor,source_ip,quarterly=quarterly)
                    if alerts: record_alert_setting(cursor,user_id,True,actor,source_ip)
                    cursor.execute("""INSERT INTO zvpn.vpn_ip_allocations
                        (pool_id,peer_id,ip_address,allocation_type,status,reserved_reason)
                        VALUES (%s,NULL,%s::inet,'reserved','active',%s) RETURNING id""",
                        (pool["id"], str(address), f"single-user:{request_id};username:{normalized['username']}"))
                    allocation_id = cursor.fetchone()["id"]
                    cursor.execute("""INSERT INTO zvpn.bulk_user_import_rows
                        (import_id,csv_row_number,serial_no,username,ip_address,actual_username,
                         email_id,remark,validation_status,provisioning_status,vpn_user_id,ip_allocation_id)
                        VALUES (%s,2,1,%s,%s::inet,%s,%s,%s,'valid','queued',%s,%s) RETURNING id""",
                        (import_id, normalized["username"], str(address), normalized["actual_username"],
                         normalized["email_id"], normalized["remark"], user_id, allocation_id))
                    row_id = cursor.fetchone()["id"]
                    job_payload = dict(import_id=str(import_id), import_row_id=str(row_id),
                        vpn_user_id=str(user_id), requested_ip=str(address),
                        ip_allocation_id=str(allocation_id), request_source="single_user_api",
                        actor_console_user_id=actor, single_user_policy=normalized["policy"])
                    cursor.execute("""INSERT INTO zvpn.controller_jobs
                        (job_type,resource_type,resource_id,payload,status)
                        VALUES ('vpn_peer.provision','vpn_user',%s,%s,'pending') RETURNING id""",
                        (user_id, Jsonb(job_payload)))
                    job_id = cursor.fetchone()["id"]
                    mail_job_id = None
                    if send_email:
                        from app.services.mail_jobs import insert_creation_mail
                        mail_job_id = insert_creation_mail(cursor,user_id=user_id,job_id=job_id,
                            actor_id=actor,request_id=request_id,recipient=normalized['email_id'],bulk_batch_id=bulk_batch_id)
                    if bulk_batch_id:
                        cursor.execute("""UPDATE zvpn.bulk_csv_rows SET user_id=%s,provision_job_id=%s,state='queued'
                            WHERE id=%s AND batch_id=%s AND state='pending'""",(user_id,job_id,request_id,bulk_batch_id))
                        if cursor.rowcount!=1:raise Conflict('Bulk row was not available for provisioning')
                    cursor.execute("""UPDATE zvpn.bulk_user_import_rows
                        SET controller_job_id=%s WHERE id=%s""", (job_id, row_id))
                    audit_event(cursor, actor_console_user_id=actor,
                        action="vpn_user.single_create.queued", resource_type="vpn_user",
                        resource_id=user_id, source_ip=source_ip,
                        new_values={"username": normalized["username"], "vpn_ip": str(address)},
                        details={"import_id": str(import_id), "job_id": str(job_id),
                                 "request_id": request_id, "tunnel_mode": normalized["policy"]["tunnel_mode"]})
                    result = summary(dict(import_id=import_id, vpn_user_id=user_id,
                                    job_id=job_id, job_status="pending",mail_job_id=mail_job_id), normalized, False)
            return result
    except UniqueViolation as exc:
        raise Conflict("A username or VPN IP conflict occurred; this request was rolled back") from exc
