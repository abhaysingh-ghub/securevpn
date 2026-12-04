"""Optional user access deadlines; enforced through the normal disable controller."""
from datetime import datetime, timezone
from uuid import UUID
from app.db import get_connection
from app.services.admin_common import audit_event
from app.services.job_lock import lock_lifecycle
from app.services.single_user_contract import ValidationError


class ExpiryConflict(Exception):
    pass


def parse_expiry(value, *, require_future=True, now=None):
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 64:
        raise ValidationError('Access expiry must be an ISO date/time with a time zone, or null')
    try:
        result = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if result.tzinfo is None or result.utcoffset() is None:
            raise ValueError('Missing time zone')
        result = result.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise ValidationError('Access expiry must include a valid date, time and time zone') from exc
    if require_future and result <= (now or datetime.now(timezone.utc)):
        raise ValidationError('Choose a future access expiry date and time in IST')
    return result


def parse_quarterly(value):
    if not isinstance(value, bool):
        raise ValidationError('Quarterly reminder selection must be true or false')
    return value


def record_expiry(cursor, user_id, expires, actor, source_ip=None, quarterly=None):
    cursor.execute('SELECT expires_at,access_expired_at,access_expiry_quarterly FROM zvpn.vpn_users WHERE id=%s FOR UPDATE', (user_id,))
    previous = cursor.fetchone()
    before = previous['expires_at']
    selected = (previous['access_expiry_quarterly'] if quarterly is None and before == expires else False) if quarterly is None else parse_quarterly(quarterly)
    selected = selected if expires else False
    if expires is not None:
        cursor.execute('SELECT clock_timestamp() AS now')
        if expires <= cursor.fetchone()['now']:
            raise ValidationError('Choose a future access expiry date and time in IST')
    cursor.execute('''UPDATE zvpn.vpn_users SET expires_at=%s,access_expired_at=NULL,access_expiry_quarterly=%s,
        access_expiry_actor_id=%s,access_expiry_operation_id=NULL,
        access_expiry_set_at=CASE WHEN %s::timestamptz IS NULL THEN NULL
            WHEN expires_at IS DISTINCT FROM %s::timestamptz OR access_expiry_quarterly IS DISTINCT FROM %s THEN clock_timestamp()
            ELSE COALESCE(access_expiry_set_at,clock_timestamp()) END WHERE id=%s''',
        (expires, selected, actor if expires else None, expires, expires, selected, user_id))
    audit_event(cursor, actor_console_user_id=actor, action='vpn_user.access_expiry.updated',
        resource_type='vpn_user', resource_id=user_id, source_ip=source_ip,
        old_values={'expires_at': before.isoformat() if before else None},
        new_values={'expires_at': expires.isoformat() if expires else None,'access_expiry_quarterly':selected})
    prior_deadline=before or previous['access_expired_at']
    if expires is not None and prior_deadline is not None and expires>prior_deadline:
        from app.services.extension_confirmations import enqueue
        enqueue(cursor,user_id,expires,actor)


def save_expiry(username, value, actor, source_ip=None, quarterly=None, *, update_expiry=True, alerts=None, vpn_connection=None):
    if quarterly is not None: parse_quarterly(quarterly)
    expires = parse_expiry(value) if update_expiry else None
    with get_connection() as c, c.transaction(), c.cursor() as cursor:
        lock_lifecycle(cursor, ExpiryConflict)
        cursor.execute('''SELECT id,expires_at FROM zvpn.vpn_users WHERE lower(username)=lower(%s)
            AND deleted_at IS NULL AND status IN ('active','disabled') FOR UPDATE''', (username,))
        row = cursor.fetchone()
        if not row:
            raise ExpiryConflict('Allocated user was not found')
        cursor.execute('''SELECT id FROM zvpn.vpn_peers WHERE vpn_user_id=%s AND deleted_at IS NULL''', (row['id'],))
        peers = cursor.fetchall()
        if len(peers) != 1:
            raise ExpiryConflict('The user must have exactly one non-deleted peer')
        cursor.execute('''SELECT id FROM zvpn.controller_jobs WHERE status IN ('pending','running')
            AND ((resource_type='vpn_user' AND resource_id=%s) OR
                 (resource_type='vpn_peer' AND resource_id=%s)) LIMIT 1''', (row['id'], peers[0]['id']))
        if cursor.fetchone():
            raise ExpiryConflict('A user operation is in progress. Wait before changing access settings.')
        actor = str(UUID(str(actor)))
        if update_expiry:
            record_expiry(cursor, row['id'], expires, actor, source_ip, quarterly=quarterly)
        else:
            expires = row['expires_at']
        if alerts is not None:
            from app.services.after_hours_alerts import record_alert_setting
            record_alert_setting(cursor, row['id'], alerts, actor, source_ip)
        if vpn_connection is not None:
            from app.services.vpn_connection import record_connection
            record_connection(cursor, row['id'], vpn_connection, actor, source_ip)
    return {'expires_at': expires.isoformat() if expires else None}


def check_expected_expiry(cursor, user_ids, expected):
    """Called under the lifecycle lock and row lock in the normal queue transaction."""
    if len(user_ids) != 1:
        raise ExpiryConflict('Expiry requires exactly one user')
    cursor.execute('''SELECT expires_at,access_expiry_operation_id FROM zvpn.vpn_users
        WHERE id=%s AND deleted_at IS NULL AND expires_at<=clock_timestamp()''', (user_ids[0],))
    row = cursor.fetchone()
    if not row or row['expires_at'] != expected or row['access_expiry_operation_id']:
        raise ExpiryConflict('The access expiry changed or was already queued')
    cursor.execute('''SELECT j.id FROM zvpn.controller_jobs j WHERE j.status IN ('pending','running')
        AND ((j.resource_type='vpn_user' AND j.resource_id=%s) OR
             (j.resource_type='vpn_peer' AND j.resource_id IN
                (SELECT id FROM zvpn.vpn_peers WHERE vpn_user_id=%s))) LIMIT 1''', (user_ids[0],user_ids[0]))
    if cursor.fetchone():
        raise ExpiryConflict('Waiting for the existing user operation before expiry')


def process_expiries():
    """Restart-safe scan; only clears the deadline after controller-confirmed disablement."""
    from app.services.bulk_selected import queue_selected_users_operation, BulkSelectedError
    with get_connection() as c, c.transaction(), c.cursor() as cursor:
        lock_lifecycle(cursor, ExpiryConflict)
        cursor.execute('''SELECT u.id,u.expires_at,u.access_expiry_actor_id,u.access_expiry_operation_id,
            j.id AS disable_job_id,j.status AS job_status,j.payload->'_recovery'->>'classification' AS recovery_class
            FROM zvpn.vpn_users u
            LEFT JOIN zvpn.bulk_operation_items i ON i.bulk_operation_id=u.access_expiry_operation_id AND i.vpn_user_id=u.id
            LEFT JOIN zvpn.controller_jobs j ON j.id=i.controller_job_id
            WHERE u.expires_at<=clock_timestamp() AND u.deleted_at IS NULL
            AND (u.access_expiry_operation_id IS NULL OR j.status='success')
            ORDER BY u.expires_at,u.id LIMIT 100 FOR UPDATE OF u''')
        rows = cursor.fetchall()
        due = []
        for row in rows:
            if row['job_status'] == 'success':
                cursor.execute('''UPDATE zvpn.vpn_users SET access_expired_at=expires_at,expires_at=NULL,
                    access_expiry_operation_id=NULL WHERE id=%s''', (row['id'],))
                from app.services.disable_notifications import enqueue
                enqueue(cursor,row['id'],row['expires_at'],row['access_expiry_actor_id'],row['disable_job_id'])
                audit_event(cursor,actor_console_user_id=row['access_expiry_actor_id'],
                    action='vpn_user.access_expiry.disabled',resource_type='vpn_user',resource_id=row['id'],
                    details={'operation_id':str(row['access_expiry_operation_id']), 'expires_at':row['expires_at'].isoformat()})
            elif row['access_expiry_operation_id']:
                # Controller recovery owns failed/uncertain runtime outcomes; never duplicate them.
                continue
            elif row['access_expiry_actor_id']:
                due.append(row)
    for row in due:
        try:
            queue_selected_users_operation(action='disable',vpn_user_ids=[row['id']],
                actor_console_user_id=row['access_expiry_actor_id'], expected_expiry=row['expires_at'])
        except (BulkSelectedError, ExpiryConflict):
            continue  # Concurrent lifecycle work is retried on the next persisted scan.
    return len(due)
