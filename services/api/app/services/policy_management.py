"""Authenticated policy intent; only the controller writes/applies peer policy."""
import hashlib
import json
from uuid import UUID
from psycopg.types.json import Jsonb
from app.db import get_connection
from app.services.admin_common import audit_event
from app.services.job_lock import lock_lifecycle
from app.services.single_user_contract import policy, ValidationError
from app.services.single_user_limits import POLICY_RULE_LIMIT
from app.services.vpn_connection import failover_endpoint, parse_connection, record_connection

class PolicyConflict(Exception):
    pass

class PolicyNotFound(Exception):
    pass

def load_policy(cursor, username, locked=False):
    cursor.execute("""SELECT u.id AS user_id,u.username,u.email_id,u.status,u.expires_at,u.access_expired_at,u.access_expiry_quarterly,p.id AS peer_id,
        (u.after_hours_alerts_enabled_at IS NOT NULL) AS after_hours_alerts,
        u.config_endpoint,
        (SELECT setting_value FROM zvpn.system_settings WHERE setting_key='vpn.public_endpoint') AS airtel_endpoint,
        p.desired_state,p.credential_version,host(a.ip_address) AS vpn_ip
        FROM zvpn.vpn_users u JOIN zvpn.vpn_peers p ON p.vpn_user_id=u.id
        JOIN zvpn.vpn_ip_allocations a ON a.peer_id=p.id AND a.status='active'
        WHERE lower(u.username)=lower(%s) AND u.deleted_at IS NULL AND p.deleted_at IS NULL"""
        + (" FOR UPDATE OF u,p,a" if locked else ""), (username,))
    rows = cursor.fetchall()
    if not rows: raise PolicyNotFound('Active user/peer allocation not found')
    if len(rows) != 1: raise PolicyConflict('User must have exactly one allocated peer')
    peer = dict(rows[0])
    cursor.execute("SELECT id,policy_name,tunnel_mode,default_action FROM zvpn.access_policies WHERE peer_id=%s AND enabled=true", (peer['peer_id'],))
    policies = cursor.fetchall()
    if len(policies) != 1: raise PolicyConflict('Peer policy is missing or ambiguous')
    current = dict(policies[0]); policy_id = current.pop('id')
    cursor.execute("""SELECT priority,destination_type,destination_value,protocol,port_start,port_end,action,enabled
        FROM zvpn.policy_rules WHERE policy_id=%s ORDER BY priority,id""", (policy_id,))
    current['rules'] = [dict(row) for row in cursor.fetchall()]
    cursor.execute("""SELECT revision_number,apply_status,desired_config FROM zvpn.config_revisions
        WHERE resource_type='vpn_peer' AND resource_id=%s ORDER BY revision_number DESC LIMIT 1""", (peer['peer_id'],))
    revision = cursor.fetchone()
    if not revision: raise PolicyConflict('Peer configuration revision is missing')
    desired_config = revision['desired_config']
    current['client_allowed_ips'] = desired_config.get('client_allowed_ips')
    saved_endpoint = peer.pop('config_endpoint')
    profile_endpoint = desired_config.get('public_endpoint')
    selected_endpoint = saved_endpoint or peer['airtel_endpoint']
    endpoint_pending = (selected_endpoint != profile_endpoint if profile_endpoint else bool(saved_endpoint))
    from app.services.expiry_reminders import reminder_state
    reminder=reminder_state(cursor,peer['user_id'],peer['expires_at'])
    if reminder and reminder['status'] in ('scheduled','queued'):
        reminder['recipient']=peer['email_id']
    return dict(peer, expiry_reminder=reminder, policy_id=str(policy_id), policy=current,
        vpn_connection='failover' if saved_endpoint else 'airtel',
        vpn_connection_endpoint=selected_endpoint, failover_endpoint=failover_endpoint(),
        vpn_connection_pending=endpoint_pending,
        revision_number=revision['revision_number'],apply_status=revision['apply_status'],
        regeneration_required=bool(revision['desired_config'].get('configuration_regeneration_required',False)))

def get_policy(username):
    with get_connection() as connection, connection.cursor() as cursor:
        return load_policy(cursor, username)

def queue_policy(username, payload, request_id, actor, source_ip=None):
    from app.services.access_expiry import parse_expiry, record_expiry, parse_quarterly
    from app.services.after_hours_alerts import parse_alert_setting, record_alert_setting
    alerts = parse_alert_setting(payload['after_hours_alerts']) if 'after_hours_alerts' in payload else None
    vpn_connection = parse_connection(payload['vpn_connection']) if 'vpn_connection' in payload else None
    quarterly = parse_quarterly(payload['access_expiry_quarterly']) if 'access_expiry_quarterly' in payload else None
    if quarterly is not None and 'expires_at' not in payload: raise ValidationError('Quarterly selection requires expires_at')
    expiry_present = 'expires_at' in payload
    expiry = parse_expiry(payload.get('expires_at'), require_future=False)
    normalized = policy({k:v for k,v in payload.items() if k not in ('expires_at','access_expiry_quarterly','after_hours_alerts','vpn_connection')}, POLICY_RULE_LIMIT)
    request_id = str(UUID(str(request_id))); actor = str(UUID(str(actor)))
    digest_input = dict(normalized,expires_at=expiry.isoformat() if expiry else None) if expiry_present else normalized
    if quarterly is not None: digest_input['access_expiry_quarterly']=quarterly
    if alerts is not None: digest_input['after_hours_alerts']=alerts
    if vpn_connection is not None: digest_input['vpn_connection'] = vpn_connection
    digest = hashlib.sha256(json.dumps(digest_input,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    with get_connection() as connection, connection.transaction(), connection.cursor() as cursor:
        lock_lifecycle(cursor, PolicyConflict)
        state = load_policy(cursor,username,locked=True)
        if state['status'] != 'active' or state['desired_state'] != 'enabled':
            raise PolicyConflict('Policy update requires an active user and enabled peer')
        cursor.execute("""SELECT id,status,payload->>'policy_digest' AS digest FROM zvpn.controller_jobs
            WHERE job_type='vpn_peer.policy' AND resource_id=%s AND payload->>'request_id'=%s
            AND payload->>'actor_console_user_id'=%s ORDER BY created_at LIMIT 1""",
            (state['peer_id'],request_id,actor))
        existing=cursor.fetchone()
        if existing:
            if existing['digest'] != digest: raise PolicyConflict('Idempotency-Key already used with different policy')
            return dict(job_id=str(existing['id']),status=existing['status'],idempotent=True)
        cursor.execute("""SELECT id FROM zvpn.controller_jobs WHERE status IN ('pending','running')
            AND (resource_type='vpn_user' AND resource_id=%s OR resource_type='vpn_peer' AND resource_id=%s) LIMIT 1""",
            (state['user_id'],state['peer_id']))
        if cursor.fetchone(): raise PolicyConflict('This user already has an active lifecycle job')
        if expiry_present: record_expiry(cursor,state['user_id'],expiry,actor,source_ip,quarterly=quarterly)
        if alerts is not None: record_alert_setting(cursor,state['user_id'],alerts,actor,source_ip)
        if vpn_connection is not None: record_connection(cursor,state['user_id'],vpn_connection,actor,source_ip)
        intent=dict(policy=normalized,request_id=request_id,policy_digest=digest,
            actor_console_user_id=actor,vpn_user_id=str(state['user_id']),peer_id=str(state['peer_id']),
            expected_revision=state['revision_number'],expected_credential_version=state['credential_version'])
        cursor.execute("""INSERT INTO zvpn.controller_jobs(job_type,resource_type,resource_id,payload,status)
            VALUES ('vpn_peer.policy','vpn_peer',%s,%s,'pending') RETURNING id""", (state['peer_id'],Jsonb(intent)))
        job_id=cursor.fetchone()['id']
        audit_event(cursor,actor_console_user_id=actor,action='vpn_user.policy_update.queued',
            resource_type='vpn_user',resource_id=state['user_id'],source_ip=source_ip,
            details={'job_id':str(job_id),'peer_id':str(state['peer_id']),'request_id':request_id})
        return dict(job_id=str(job_id),status='pending',idempotent=False)
