"""Track opted-in WireGuard activity and queue after-hours alerts for the mail worker."""
from datetime import timedelta
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import formataddr
from html import escape

from app.db import get_connection
from app.services.admin_common import audit_event
from app.services.expiry_reminders import IST, expiry_label
from app.services.graph_mail import MailThrottled, load_graph_settings, send_graph_message
from app.services.mail_transport import MailConfigurationError, MailRejected
from app.services.runtime_state import RUNTIME_STALE_AFTER_SECONDS
from app.services.single_user_contract import ValidationError

RECIPIENTS = ()
INACTIVITY = timedelta(minutes=5)
FRESHNESS = timedelta(seconds=RUNTIME_STALE_AFTER_SECONDS)
SIGNATURE = '''Thanks & Regards

Services Team (Whizhack Technologies Pvt. Ltd.)
Website -  https://whizhack.com
Please care with WHIZHACK TECHNOLOGIES for the Environment🌳and only print this email if necessary !
'''


def parse_alert_setting(value):
    if not isinstance(value, bool):
        raise ValidationError('After-hours VPN alerts must be true or false')
    return value


def record_alert_setting(cursor, user_id, enabled, actor, source_ip=None):
    cursor.execute('''UPDATE zvpn.vpn_users SET after_hours_alerts_enabled_at=
        CASE WHEN %s THEN clock_timestamp() ELSE NULL END
        WHERE id=%s AND (after_hours_alerts_enabled_at IS NOT NULL)<>%s''',
        (enabled, user_id, enabled))
    if cursor.rowcount:
        audit_event(cursor, actor_console_user_id=actor, action='vpn_user.after_hours_alerts.updated',
                    resource_type='vpn_user', resource_id=user_id, source_ip=source_ip,
                    new_values={'after_hours_alerts': enabled})


def after_hours(at):
    local = at.astimezone(IST)
    return local.weekday() >= 5 or local.hour < 10 or local.hour >= 18


def next_observation(sample, previous, now):
    """Return the next tracking state and an optional event to persist with it."""
    collected = sample['collected_at']
    enabled_at = sample['enabled_at']
    if (sample['actual_state'] not in ('present', 'missing', 'disabled')
            or not enabled_at <= collected <= now or now - collected > FRESHNESS):
        return None
    if previous and collected <= previous['collected_at']:
        return None

    present = sample['actual_state'] == 'present'
    handshake = sample['latest_handshake_at'] if present else None
    if handshake and (handshake > collected or collected - handshake >= INACTIVITY):
        handshake = None
    received = sample['rx_bytes_total'] if present else None
    last = previous['last_activity_at'] if previous else None
    number = previous['connection_number'] if previous else None
    activity = None
    if handshake and (not previous or handshake > previous['collected_at']):
        activity = handshake
    if (previous and received is not None and previous['rx_bytes'] is not None
            and received > previous['rx_bytes'] and activity is None):
        activity = collected

    event = None
    if activity:
        if last is None and activity >= enabled_at and sample['can_start'] and after_hours(activity):
            event = 'active'
        last = max(last, activity) if last else activity
    elif last and collected - last >= INACTIVITY:
        if number is not None:
            event = 'inactive'
        else:
            last = None
    return dict(collected_at=collected, handshake_at=handshake, rx_bytes=received,
                last_activity_at=last, connection_number=number), event


def enqueue_event(cursor, sample, state, event):
    user_id = sample['vpn_user_id']
    last = state['last_activity_at']
    if event == 'active':
        number = cursor.execute('''SELECT coalesce(max(connection_number),0)+1 AS number
            FROM zvpn.after_hours_alert_mail WHERE vpn_user_id=%s''', (user_id,)).fetchone()['number']
        connected = last
        name = (sample['display_name'] or '').strip() or sample['username']
    else:
        number = state['connection_number']
        opened = cursor.execute('''SELECT connected_at,display_name FROM zvpn.after_hours_alert_mail
            WHERE vpn_user_id=%s AND connection_number=%s AND event_kind='active' ''',
            (user_id, number)).fetchone()
        connected = opened['connected_at']
        name = opened['display_name']
    row = cursor.execute('''INSERT INTO zvpn.after_hours_alert_mail
        (vpn_user_id,enabled_at,connection_number,event_kind,display_name,connected_at,last_activity_at)
        VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id''',
        (user_id, sample['enabled_at'], number, event, name, connected, last)).fetchone()
    audit_event(cursor, actor_console_user_id=None, action='vpn_user.after_hours_alert.'+event,
                resource_type='vpn_user', resource_id=user_id,
                details={'alert_id': str(row['id']), 'connection_number': number,
                         'connected_at': connected.isoformat(), 'last_activity_at': last.isoformat(),
                         'observed_at': sample['collected_at'].isoformat()})
    state['connection_number'] = number if event == 'active' else None
    if event == 'inactive':
        state['last_activity_at'] = None


def sync_after_hours_alerts(now=None):
    with get_connection() as connection, connection.transaction(), connection.cursor() as cursor:
        now = now or cursor.execute('SELECT clock_timestamp() AS now').fetchone()['now']
        samples = cursor.execute('''SELECT u.id AS vpn_user_id,u.username,u.display_name,
            u.after_hours_alerts_enabled_at AS enabled_at,p.id AS peer_id,
            (u.status='active' AND p.desired_state='enabled') AS can_start,
            r.actual_state,r.collected_at,r.latest_handshake_at,r.rx_bytes_total
            FROM zvpn.vpn_users u
            JOIN LATERAL (SELECT id,desired_state FROM zvpn.vpn_peers
                WHERE vpn_user_id=u.id AND deleted_at IS NULL ORDER BY id LIMIT 1) p ON true
            JOIN zvpn.peer_runtime_state r ON r.peer_id=p.id
            WHERE u.deleted_at IS NULL AND u.after_hours_alerts_enabled_at IS NOT NULL
            ORDER BY u.id FOR UPDATE OF u''').fetchall()
        for sample in samples:
            previous = cursor.execute('''SELECT * FROM zvpn.after_hours_alert_state
                WHERE vpn_user_id=%s AND enabled_at=%s AND peer_id=%s''',
                (sample['vpn_user_id'], sample['enabled_at'], sample['peer_id'])).fetchone()
            observation = next_observation(sample, previous, now)
            if observation is None:
                continue
            state, event = observation
            if event:
                enqueue_event(cursor, sample, state, event)
            cursor.execute('''INSERT INTO zvpn.after_hours_alert_state
                (vpn_user_id,peer_id,enabled_at,collected_at,handshake_at,rx_bytes,last_activity_at,connection_number)
                VALUES (%(vpn_user_id)s,%(peer_id)s,%(enabled_at)s,%(collected_at)s,%(handshake_at)s,
                    %(rx_bytes)s,%(last_activity_at)s,%(connection_number)s)
                ON CONFLICT (vpn_user_id) DO UPDATE SET
                    peer_id=EXCLUDED.peer_id,enabled_at=EXCLUDED.enabled_at,collected_at=EXCLUDED.collected_at,
                    handshake_at=EXCLUDED.handshake_at,rx_bytes=EXCLUDED.rx_bytes,
                    last_activity_at=EXCLUDED.last_activity_at,connection_number=EXCLUDED.connection_number''',
                {**sample, **state})


def build_alert_message(settings, job):
    name = job['display_name']
    name_token = '{display_name}'
    connected = expiry_label(job['connected_at']).replace(', ', ' at ', 1)
    if job['event_kind'] == 'active':
        status, dot = 'ACTIVE', '🟢'
        color, background = '#14532d', '#dcfce7'
        body = f'''Hello,

ZeroHackVPN detected a VPN connection (ACTIVE) outside office hours for {name_token}.

Connection detected · {connected}

Please review this activity in the ZeroHackVPN console if it was unexpected.

{SIGNATURE}'''
    else:
        status, dot = 'INACTIVE', '🔴'
        color, background = '#991b1b', '#fee2e2'
        last = expiry_label(job['last_activity_at']).replace(', ', ' at ', 1)
        minutes = int((job['last_activity_at'] - job['connected_at']).total_seconds() // 60)
        reference = f"Connection-{job['connection_number']:02d}"
        body = f'''Hello,

ZeroHackVPN detected that the after-hours VPN session for {name_token}
became (INACTIVE).

Connection detected · {connected}
Last activity observed · {last}
Session reference: {reference} (After-Office-Hours-Session)
Total Time: {minutes} Minutes ({reference})

{SIGNATURE}'''
    message = EmailMessage(policy=SMTP)
    message['From'] = formataddr((settings.sender_name, settings.sender))
    message['To'] = ', '.join(RECIPIENTS)
    message['Reply-To'] = RECIPIENTS[0]
    safe_name = ' '.join(name.split())
    message['Subject'] = f'ZeroHackVPN Alert | After-Office-Hours-Session {dot} {status} | {safe_name}'
    message['Message-ID'] = f'<zvpn-after-hours-{job["id"]}@{settings.sender.rsplit("@", 1)[1]}>'
    message.set_content(body.replace(name_token, name))
    # Escape each piece before inserting the markup, including a user-supplied display name.
    highlighted = escape(body).replace(
        f'({status})',
        f'<strong style="color:{color};background-color:{background};padding:2px 5px;">({status})</strong>',
        1,
    ).replace(name_token, f'<u style="text-decoration:underline;">{escape(name)}</u>', 1)
    html = highlighted.replace('\n', '<br>\n')
    message.add_alternative(
        f'<html><body><div style="font-family:Arial,sans-serif;font-size:14px;line-height:1.5;">{html}</div></body></html>',
        subtype='html',
    )
    return message


def recover_after_hours_alerts(connection):
    connection.execute("UPDATE zvpn.after_hours_alert_mail SET status='needs_review' WHERE status='sending'")


def finish(cursor, job, status, provider_id=None):
    cursor.execute('UPDATE zvpn.after_hours_alert_mail SET status=%s,provider_request_id=%s WHERE id=%s',
                   (status, provider_id, job['id']))
    audit_event(cursor, actor_console_user_id=None, action='vpn_user.after_hours_alert.mail_'+status,
                resource_type='vpn_user', resource_id=job['vpn_user_id'],
                details={'alert_id': str(job['id']), 'event_kind': job['event_kind'],
                         'connection_number': job['connection_number'], 'provider_request_id': provider_id})


def process_after_hours_alert():
    from app.services.mail_jobs import sender_available

    with get_connection() as connection, connection.transaction(), connection.cursor() as cursor:
        job = cursor.execute('''SELECT m.*,
            (u.deleted_at IS NULL AND u.after_hours_alerts_enabled_at=m.enabled_at) AS opted_in
            FROM zvpn.after_hours_alert_mail m JOIN zvpn.vpn_users u ON u.id=m.vpn_user_id
            WHERE m.status='queued' AND m.available_at<=clock_timestamp()
            AND (m.event_kind='active' OR NOT EXISTS (
                SELECT 1 FROM zvpn.after_hours_alert_mail first
                WHERE first.vpn_user_id=m.vpn_user_id AND first.connection_number=m.connection_number
                AND first.event_kind='active' AND first.status IN ('queued','sending')))
            ORDER BY m.created_at,m.id LIMIT 1 FOR UPDATE OF m SKIP LOCKED''').fetchone()
        if not job:
            return False
        if not job['opted_in']:
            finish(cursor, job, 'cancelled')
            return True
        if not sender_available(cursor):
            return False
        cursor.execute("""UPDATE zvpn.after_hours_alert_mail SET status='sending',
            submitted_at=clock_timestamp() WHERE id=%s""", (job['id'],))

    submitting = False
    try:
        settings = load_graph_settings()
        message = build_alert_message(settings, job)
        with get_connection() as connection, connection.transaction(), connection.cursor() as cursor:
            enabled = cursor.execute('''SELECT id FROM zvpn.vpn_users
                WHERE id=%s AND deleted_at IS NULL AND after_hours_alerts_enabled_at=%s FOR UPDATE''',
                (job['vpn_user_id'], job['enabled_at'])).fetchone()
            if not enabled:
                finish(cursor, job, 'cancelled')
                return True
            submitting = True
            provider_id = send_graph_message(settings, message)
            finish(cursor, job, 'accepted', provider_id)
    except MailThrottled as error:
        with get_connection() as connection, connection.transaction() as _:
            connection.execute("""UPDATE zvpn.after_hours_alert_mail SET status='queued',
                available_at=clock_timestamp()+make_interval(secs=>%s) WHERE id=%s AND status='sending'""",
                (error.delay, job['id']))
            connection.execute('UPDATE zvpn.mail_sender_control SET paused_until=clock_timestamp()+make_interval(secs=>%s) WHERE id=1',
                               (error.delay,))
    except (MailConfigurationError, MailRejected):
        with get_connection() as connection, connection.cursor() as cursor:
            finish(cursor, job, 'failed')
    except Exception:
        with get_connection() as connection, connection.cursor() as cursor:
            finish(cursor, job, 'needs_review' if submitting else 'failed')
    return True
