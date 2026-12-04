"""Hourly and quarterly expiry reminders handled by the shared mail worker."""
from datetime import datetime, time, timedelta, timezone
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import formataddr
from uuid import UUID
from app.db import get_connection
from app.services.admin_common import audit_event
from app.services.graph_mail import load_graph_settings, send_graph_message, MailThrottled
from app.services.mail_transport import mailbox, MailConfigurationError, MailRejected

IST = timezone(timedelta(hours=5,minutes=30))
MONTHS = ('January','February','March','April','May','June','July','August','September','October','November','December')
SUBJECT = 'ZeroHackVPN Access Expiry Reminder'
REMINDER_BODY = '''Hello,

This is a reminder that your ZeroHackVPN access will expire in 1 hour.
Access Expiry: {expiry}

Your VPN access will be automatically disabled once the above expiry time is reached.

If you require continued access, please contact your administrator before the expiry time.

To request an extension, please email:
support@example.invalid OR support@example.invalid


Thanks & Regards

Services Team (Whizhack Technologies Pvt. Ltd.)
Website -  https://whizhack.com
Please care with WHIZHACK TECHNOLOGIES for the Environment🌳and only print this email if necessary !
'''


def utc_now():
    return datetime.now(timezone.utc)


def expiry_label(expires):
    date = expires.astimezone(IST)
    return (f'{date.day:02d} {MONTHS[date.month-1]} {date.year}, '
            f'{date.hour%12 or 12:02d}:{date.minute:02d} {"PM" if date.hour>=12 else "AM"} IST')


def build_reminder_message(settings, *, recipient, expires, delivery_id, reminder_kind='hourly'):
    message = EmailMessage(policy=SMTP)
    message['From'] = formataddr((settings.sender_name,settings.sender))
    message['To'] = mailbox(recipient)
    message['Reply-To'] = 'support@example.invalid'
    message['Subject'] = SUBJECT
    message['Message-ID'] = f'<zvpn-expiry-{UUID(str(delivery_id))}@{settings.sender.rsplit("@",1)[1]}>'
    body=REMINDER_BODY
    label=expiry_label(expires)
    if reminder_kind=='quarterly':
        body=body.replace('This is a reminder that your ZeroHackVPN access will expire in 1 hour.\nAccess Expiry: {expiry}',
            'This is a reminder that your ZeroHackVPN access will expire on {expiry}.')
        label=label.replace(', ',' at ',1)
    message.set_content(body.format(expiry=label))
    return message


def sync_expiry_reminders():
    """Reconcile changes even if the API/mail worker restarted between writes."""
    now = utc_now()
    with get_connection() as c, c.transaction(), c.cursor() as cursor:
        cursor.execute('''UPDATE zvpn.access_expiry_reminders r SET status='cancelled',
            detail=CASE WHEN r.reminder_kind='quarterly' AND (r.due_at AT TIME ZONE 'Asia/Kolkata')::time<>time '10:00'
                THEN 'Quarterly reminders are scheduled once daily at 10:00 AM IST'
                ELSE 'Expiry changed, removed, reached, or VPN access is no longer enabled' END,updated_at=now()
            WHERE r.status IN ('scheduled','queued') AND (
                (r.reminder_kind='quarterly' AND (r.due_at AT TIME ZONE 'Asia/Kolkata')::time<>time '10:00')
                OR NOT EXISTS (
                SELECT 1 FROM zvpn.vpn_users u JOIN zvpn.vpn_peers p ON p.vpn_user_id=u.id AND p.deleted_at IS NULL
                WHERE u.id=r.vpn_user_id AND u.deleted_at IS NULL AND u.status='active'
                AND p.desired_state='enabled' AND u.expires_at=r.expires_at AND u.expires_at>%s
                AND u.access_expiry_quarterly=(r.reminder_kind='quarterly')))
            RETURNING r.id,r.vpn_user_id,r.actor_id''',(now,))
        for row in cursor.fetchall():
            audit_event(cursor,actor_console_user_id=row['actor_id'],action='vpn_user.expiry_reminder.cancelled',
                resource_type='vpn_user',resource_id=row['vpn_user_id'],details={'reminder_id':str(row['id'])})
        cursor.execute('''INSERT INTO zvpn.access_expiry_reminders
            (vpn_user_id,expires_at,due_at,scheduled_at,actor_id,recipient,available_at)
            SELECT u.id,u.expires_at,u.expires_at-interval '1 hour',
                COALESCE(u.access_expiry_set_at,u.created_at),COALESCE(u.access_expiry_actor_id,u.created_by),
                u.email_id,u.expires_at-interval '1 hour'
            FROM zvpn.vpn_users u WHERE u.deleted_at IS NULL AND u.status='active' AND u.expires_at>%s AND NOT u.access_expiry_quarterly
            AND EXISTS(SELECT 1 FROM zvpn.vpn_peers p WHERE p.vpn_user_id=u.id AND p.deleted_at IS NULL AND p.desired_state='enabled')
            ON CONFLICT (vpn_user_id,expires_at,reminder_kind,due_at) DO UPDATE SET status='scheduled',
                scheduled_at=EXCLUDED.scheduled_at,actor_id=EXCLUDED.actor_id,recipient=EXCLUDED.recipient,
                available_at=EXCLUDED.available_at,detail=NULL,updated_at=now()
            WHERE access_expiry_reminders.status='cancelled' OR
                (access_expiry_reminders.status='skipped' AND access_expiry_reminders.scheduled_at IS DISTINCT FROM EXCLUDED.scheduled_at)
            RETURNING id,vpn_user_id,actor_id,due_at,expires_at''',(now,))
        rows = cursor.fetchall()
        cursor.execute('''INSERT INTO zvpn.access_expiry_reminders
            (vpn_user_id,expires_at,due_at,scheduled_at,actor_id,recipient,available_at,reminder_kind)
            SELECT u.id,u.expires_at,slot.due_at,COALESCE(u.access_expiry_set_at,u.created_at),
                COALESCE(u.access_expiry_actor_id,u.created_by),u.email_id,slot.due_at,'quarterly'
            FROM zvpn.vpn_users u
            CROSS JOIN LATERAL generate_series(0,14) AS d(day_offset)
            CROSS JOIN LATERAL (SELECT (((u.expires_at AT TIME ZONE 'Asia/Kolkata')::date-14+d.day_offset)
                +time '10:00') AT TIME ZONE 'Asia/Kolkata' AS due_at) slot
            WHERE u.deleted_at IS NULL AND u.status='active' AND u.access_expiry_quarterly AND u.expires_at>%s
            AND slot.due_at<u.expires_at
            AND EXISTS(SELECT 1 FROM zvpn.vpn_peers p WHERE p.vpn_user_id=u.id AND p.deleted_at IS NULL AND p.desired_state='enabled')
            ON CONFLICT (vpn_user_id,expires_at,reminder_kind,due_at) DO UPDATE SET status='scheduled',
                scheduled_at=EXCLUDED.scheduled_at,actor_id=EXCLUDED.actor_id,recipient=EXCLUDED.recipient,
                available_at=EXCLUDED.available_at,detail=NULL,updated_at=now()
            WHERE access_expiry_reminders.status='cancelled' OR
                (access_expiry_reminders.status='skipped' AND access_expiry_reminders.scheduled_at IS DISTINCT FROM EXCLUDED.scheduled_at)
            RETURNING id,vpn_user_id,actor_id,due_at,expires_at''',(now,))
        rows += cursor.fetchall()
        for row in rows:
            audit_event(cursor,actor_console_user_id=row['actor_id'],action='vpn_user.expiry_reminder.scheduled',
                resource_type='vpn_user',resource_id=row['vpn_user_id'],details={'reminder_id':str(row['id']),
                'due_at':row['due_at'].isoformat(),'expires_at':row['expires_at'].isoformat()})
    return len(rows)


def reminder_state(cursor, user_id, expires=None):
    cursor.execute('''SELECT status,due_at,expires_at,recipient,accepted_at,detail,reminder_kind
        FROM zvpn.access_expiry_reminders WHERE vpn_user_id=%s
        AND (%s::timestamptz IS NULL OR expires_at=%s)
        ORDER BY CASE WHEN status IN ('scheduled','queued') AND due_at>=now() THEN 0 ELSE 1 END,
            CASE WHEN status IN ('scheduled','queued') AND due_at>=now() THEN due_at END ASC,
            due_at DESC,created_at DESC,id DESC LIMIT 1''',(user_id,expires,expires))
    row = cursor.fetchone()
    return dict(row) if row else None


def recover_interrupted_reminders(connection):
    connection.execute('''UPDATE zvpn.access_expiry_reminders SET status='needs_review',
        detail='Mail worker restarted during submission; review before retrying',updated_at=now()
        WHERE status='sending' ''')


def finish(cursor,job,status,detail,provider_id=None):
    cursor.execute('''UPDATE zvpn.access_expiry_reminders SET status=%s,detail=%s,
        provider_request_id=%s,accepted_at=CASE WHEN %s='accepted' THEN clock_timestamp() ELSE accepted_at END,
        updated_at=now() WHERE id=%s''',(status,detail[:300],provider_id,status,job['id']))
    audit_event(cursor,actor_console_user_id=job['actor_id'],action='vpn_user.expiry_reminder.'+status,
        resource_type='vpn_user',resource_id=job['vpn_user_id'],
        details={'reminder_id':str(job['id']),'expires_at':job['expires_at'].isoformat()})


def eligible(cursor,job):
    cursor.execute('''SELECT u.status,u.deleted_at,u.email_id,u.expires_at,u.access_expiry_quarterly,p.desired_state
        FROM zvpn.vpn_users u JOIN zvpn.vpn_peers p ON p.vpn_user_id=u.id AND p.deleted_at IS NULL
        WHERE u.id=%s FOR UPDATE OF u,p''',(job['vpn_user_id'],))
    rows = cursor.fetchall()
    if len(rows)!=1:
        return None
    row = rows[0]
    if (row['deleted_at'] is not None or row['status']!='active' or row['desired_state']!='enabled'
            or row['expires_at']!=job['expires_at'] or row['expires_at']<=utc_now()
            or row['access_expiry_quarterly']!=(job['reminder_kind']=='quarterly')):
        return None
    return row


def process_expiry_reminder():
    from app.services.mail_jobs import sender_available
    now = utc_now()
    with get_connection() as c, c.transaction(), c.cursor() as cursor:
        cursor.execute('''SELECT * FROM zvpn.access_expiry_reminders
            WHERE status IN ('scheduled','queued') AND due_at<=%s AND available_at<=%s
            ORDER BY expires_at,created_at,id LIMIT 1 FOR UPDATE SKIP LOCKED''',(now,now))
        job=cursor.fetchone()
        if not job:return False
        if job['reminder_kind']=='quarterly':
            local_due=job['due_at'].astimezone(IST)
            if local_due.time()!=time(10):
                finish(cursor,job,'cancelled','Quarterly reminders are scheduled once daily at 10:00 AM IST')
                return True
        if job['scheduled_at']>job['due_at']:
            finish(cursor,job,'skipped','Quarterly reminder time passed before this schedule was set' if job['reminder_kind']=='quarterly'
                else 'Expiry was set less than one hour ahead; the one-hour reminder was skipped')
            return True
        if job['reminder_kind']=='quarterly':
            local_now=now.astimezone(IST)
            if local_now.date()!=local_due.date() or local_now.hour>=16:
                finish(cursor,job,'skipped','Quarterly reminder slot passed; waiting for the next scheduled slot')
                return True
        row=eligible(cursor,job)
        if not row:
            finish(cursor,job,'cancelled','The expiry or user access changed before the reminder')
            return True
        try:recipient=mailbox(row['email_id'])
        except MailConfigurationError:
            finish(cursor,job,'skipped','No valid registered email address is available')
            return True
        if not sender_available(cursor):return False
        cursor.execute('''UPDATE zvpn.access_expiry_reminders SET status='sending',recipient=%s,
            submitted_at=clock_timestamp(),attempts=attempts+1,updated_at=now() WHERE id=%s''',(recipient,job['id']))
        job['recipient']=recipient
    # 'sending' is durable before any network call. A crash will require review, not a resend.
    submitting=False
    try:
        settings=load_graph_settings()
        with get_connection() as c, c.transaction(), c.cursor() as cursor:
            row=eligible(cursor,job)
            if not row:
                finish(cursor,job,'cancelled','Expiry or user access changed before submission')
                return True
            recipient=mailbox(row['email_id'])
            cursor.execute('UPDATE zvpn.access_expiry_reminders SET recipient=%s WHERE id=%s',(recipient,job['id']))
            message=build_reminder_message(settings,recipient=recipient,expires=job['expires_at'],delivery_id=job['id'],reminder_kind=job['reminder_kind'])
            submitting=True
            provider_id=send_graph_message(settings,message)
            finish(cursor,job,'accepted','Microsoft accepted the expiry reminder for delivery',provider_id)
    except MailThrottled as exc:
        with get_connection() as c:
            c.execute('''UPDATE zvpn.access_expiry_reminders SET status='queued',detail=%s,
                available_at=clock_timestamp()+make_interval(secs=>%s),updated_at=now() WHERE id=%s AND status='sending' ''',
                (str(exc),exc.delay,job['id']))
            c.execute('UPDATE zvpn.mail_sender_control SET paused_until=clock_timestamp()+make_interval(secs=>%s) WHERE id=1',(exc.delay,))
    except (MailRejected,MailConfigurationError) as exc:
        with get_connection() as c,c.cursor() as cursor:finish(cursor,job,'failed',str(exc))
    except Exception:
        with get_connection() as c,c.cursor() as cursor:
            finish(cursor,job,'needs_review' if submitting else 'failed',
                'Submission outcome is uncertain; review before retrying' if submitting else 'Unable to prepare the reminder; no submission was attempted')
    return True
