"""Durable extension confirmations, sent only by the single shared mail worker."""
from datetime import datetime,timezone
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import formataddr
from uuid import UUID
from app.db import get_connection
from app.services.admin_common import audit_event
from app.services.expiry_reminders import IST,MONTHS
from app.services.graph_mail import load_graph_settings,send_graph_message,MailThrottled
from app.services.mail_transport import mailbox,MailConfigurationError,MailRejected

WEEKDAYS=('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')
SUBJECT='ZeroHackVPN Access Extension Confirmation'
BODY='''Hello,

Your ZeroHackVPN access has been extended until {expiry}, as per your request.

Your VPN access will be automatically disabled once the above expiry time is reached.

For further assistance, please email:
support@example.invalid OR support@example.invalid

Thanks & Regards

Services Team (Whizhack Technologies Pvt. Ltd.)
Website - https://whizhack.com
Please care with WHIZHACK TECHNOLOGIES for the Environment🌳and only print this email if necessary !
'''

def utc_now():return datetime.now(timezone.utc)

def expiry_label(expires):
    date=expires.astimezone(IST)
    return (f'{date.day:02d} {MONTHS[date.month-1]} {date.year} ({WEEKDAYS[date.weekday()]}), '
        f'{date.hour%12 or 12:02d}:{date.minute:02d} {"PM" if date.hour>=12 else "AM"} IST')

def build_message(settings,*,recipient,expires,delivery_id):
    message=EmailMessage(policy=SMTP)
    message['From']=formataddr((settings.sender_name,settings.sender))
    message['To']=mailbox(recipient)
    message['Reply-To']='support@example.invalid'
    message['Subject']=SUBJECT
    message['Message-ID']=f'<zvpn-extension-{UUID(str(delivery_id))}@{settings.sender.rsplit("@",1)[1]}>'
    message.set_content(BODY.format(expiry=expiry_label(expires)))
    return message

def enqueue(cursor,user_id,expires,actor):
    cursor.execute('SELECT id FROM zvpn.access_extension_confirmations WHERE vpn_user_id=%s AND expires_at=%s',(user_id,expires))
    if cursor.fetchone():return None
    cursor.execute('''INSERT INTO zvpn.access_extension_confirmations(vpn_user_id,expires_at,actor_id,recipient)
        SELECT id,%s,%s,email_id FROM zvpn.vpn_users WHERE id=%s
        ON CONFLICT(vpn_user_id,expires_at) DO NOTHING RETURNING id''',(expires,actor,user_id))
    row=cursor.fetchone()
    if row:
        audit_event(cursor,actor_console_user_id=actor,action='vpn_user.extension_confirmation.queued',
            resource_type='vpn_user',resource_id=user_id,details={'confirmation_id':str(row['id']),'expires_at':expires.isoformat()})
    return row['id'] if row else None

def recover_interrupted(connection):
    connection.execute('''UPDATE zvpn.access_extension_confirmations SET status='needs_review',
        detail='Mail worker restarted during submission; review before retrying',updated_at=now() WHERE status='sending' ''')

def finish(cursor,job,status,detail,provider_id=None):
    cursor.execute('''UPDATE zvpn.access_extension_confirmations SET status=%s,detail=%s,provider_request_id=%s,
        accepted_at=CASE WHEN %s='accepted' THEN clock_timestamp() ELSE accepted_at END,updated_at=now() WHERE id=%s''',
        (status,detail[:300],provider_id,status,job['id']))
    audit_event(cursor,actor_console_user_id=job['actor_id'],action='vpn_user.extension_confirmation.'+status,
        resource_type='vpn_user',resource_id=job['vpn_user_id'],details={'confirmation_id':str(job['id']),'expires_at':job['expires_at'].isoformat()})

def eligible(cursor,job):
    cursor.execute('''SELECT id,email_id,status,expires_at,deleted_at FROM zvpn.vpn_users WHERE id=%s FOR UPDATE''',(job['vpn_user_id'],))
    user=cursor.fetchone()
    if (not user or user['deleted_at'] is not None or user['status'] not in ('active','disabled')
        or user['expires_at']!=job['expires_at'] or user['expires_at']<=utc_now()):return None
    return user

def process_confirmation():
    from app.services.mail_jobs import sender_available
    with get_connection() as c,c.transaction(),c.cursor() as cursor:
        cursor.execute('''SELECT * FROM zvpn.access_extension_confirmations WHERE status='queued' AND available_at<=%s
            ORDER BY created_at,id LIMIT 1 FOR UPDATE SKIP LOCKED''',(utc_now(),))
        job=cursor.fetchone()
        if not job:return False
        user=eligible(cursor,job)
        if not user:
            finish(cursor,job,'cancelled','The saved expiry changed, was removed, or was reached before confirmation')
            return True
        try:recipient=mailbox(user['email_id'])
        except MailConfigurationError:
            finish(cursor,job,'skipped','No valid registered email address is available')
            return True
        if not sender_available(cursor):return False
        cursor.execute('''UPDATE zvpn.access_extension_confirmations SET status='sending',recipient=%s,
            submitted_at=clock_timestamp(),attempts=attempts+1,updated_at=now() WHERE id=%s''',(recipient,job['id']))
    submitting=False
    try:
        settings=load_graph_settings()
        with get_connection() as c,c.transaction(),c.cursor() as cursor:
            user=eligible(cursor,job)
            if not user:
                finish(cursor,job,'cancelled','The saved expiry changed before submission')
                return True
            recipient=mailbox(user['email_id'])
            cursor.execute('UPDATE zvpn.access_extension_confirmations SET recipient=%s WHERE id=%s',(recipient,job['id']))
            message=build_message(settings,recipient=recipient,expires=job['expires_at'],delivery_id=job['id'])
            submitting=True
            provider_id=send_graph_message(settings,message)
            finish(cursor,job,'accepted','Microsoft accepted the extension confirmation for delivery',provider_id)
    except MailThrottled as exc:
        with get_connection() as c:
            c.execute('''UPDATE zvpn.access_extension_confirmations SET status='queued',detail=%s,
                available_at=clock_timestamp()+make_interval(secs=>%s),updated_at=now() WHERE id=%s AND status='sending' ''',
                (str(exc)[:300],exc.delay,job['id']))
            c.execute('UPDATE zvpn.mail_sender_control SET paused_until=clock_timestamp()+make_interval(secs=>%s) WHERE id=1',(exc.delay,))
    except (MailRejected,MailConfigurationError) as exc:
        with get_connection() as c,c.cursor() as cursor:finish(cursor,job,'failed',str(exc))
    except Exception:
        with get_connection() as c,c.cursor() as cursor:
            finish(cursor,job,'needs_review' if submitting else 'failed',
                'Submission outcome is uncertain; review before retrying' if submitting else 'Unable to prepare confirmation; no submission attempted')
    return True
