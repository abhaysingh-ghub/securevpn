"""Durable mail intent and serialized one-time credential delivery."""
import os
from uuid import UUID
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.errors import UniqueViolation
from app.db import get_connection
from app.services.admin_common import audit_event
from app.services.credential_delivery import credential_aad, load_master_key
from app.services.graph_mail import load_graph_settings, send_graph_message, MailThrottled
from app.services.mail_transport import build_vpn_message, mailbox, MailConfigurationError, MailRejected, MailOutcomeUnknown


class MailConflict(Exception):
    pass


def ensure_mail_ready():
    load_graph_settings()


def guard_mail_delivery(cursor, row, conflict):
    cursor.execute("""SELECT id FROM zvpn.mail_delivery_jobs
        WHERE (credential_id=%s OR (credential_id IS NULL AND vpn_user_id=%s))
        AND status IN ('waiting_provisioning','queued','sending','needs_review') LIMIT 1""",
        (row['credential_id'], row['vpn_user_id']))
    if cursor.fetchone():
        raise conflict('This configuration is reserved for mail delivery. Check mail status before downloading.')


def insert_creation_mail(cursor, *, user_id, job_id, actor_id, request_id, recipient, bulk_batch_id=None):
    mailbox(recipient)
    cursor.execute("""INSERT INTO zvpn.mail_delivery_jobs
        (request_id,actor_id,vpn_user_id,creation_job_id,recipient,status,bulk_batch_id)
        VALUES (%s,%s,%s,%s,%s,'waiting_provisioning',%s) RETURNING id""",
        (request_id, actor_id, user_id, job_id, recipient,bulk_batch_id))
    return cursor.fetchone()['id']


def validate_credential(row):
    if (row['deleted_at'] is not None or row['user_status'] != 'active'
            or row['desired_state'] != 'enabled'):
        raise MailConflict('The VPN user must be active with an enabled peer')
    if (row['delivered_at'] is not None or row['revoked_at'] is not None
            or row['is_expired'] is not False or row['config_delivery_status'] != 'available_once'):
        raise MailConflict('The configuration is unavailable, expired, revoked or already delivered. Regenerate it before sending.')
    if row['encryption_algorithm'] != 'AES-256-GCM':
        raise MailConflict('Unsupported configuration encryption')


CREDENTIAL_SELECT = """SELECT u.id AS vpn_user_id,u.username,u.email_id,u.deleted_at,
    u.status AS user_status,p.id AS peer_id,p.desired_state,p.credential_version,
    p.config_delivery_status,c.id AS credential_id,c.encryption_algorithm,
    c.nonce,c.encrypted_config,c.delivered_at,c.revoked_at,(c.expires_at<=now()) AS is_expired
    FROM zvpn.vpn_users u JOIN zvpn.vpn_peers p ON p.vpn_user_id=u.id AND p.deleted_at IS NULL
    JOIN zvpn.peer_one_time_credentials c ON c.peer_id=p.id AND c.credential_version=p.credential_version
    WHERE u.id=%s ORDER BY p.created_at DESC LIMIT 1 FOR UPDATE OF u,p,c"""


def prepare_bulk_mail(cursor,row,job):
    if not row or not job.get('bulk_batch_id'):return
    from app.services.bulk_archive import archive_for_user
    archive_for_user(cursor,row['vpn_user_id'])
    cursor.execute('SELECT encrypted_config,nonce FROM zvpn.bulk_config_archive WHERE batch_id=%s AND credential_id=%s',
                   (job['bulk_batch_id'],row['credential_id']))
    archive=cursor.fetchone()
    if archive:
        # The batch archive is retained while the current key remains active.
        row['encrypted_config']=archive['encrypted_config'];row['nonce']=archive['nonce'];row['is_expired']=False


def sender_available(cursor):
    cursor.execute("""SELECT
        ((SELECT count(*) FROM zvpn.mail_delivery_jobs WHERE submitted_at>now()-interval '30 seconds') +
         (SELECT count(*) FROM zvpn.access_expiry_reminders WHERE submitted_at>now()-interval '30 seconds') + (SELECT count(*) FROM zvpn.access_extension_confirmations WHERE submitted_at>now()-interval '30 seconds') + (SELECT count(*) FROM zvpn.access_disable_notifications WHERE submitted_at>now()-interval '30 seconds') +
         (SELECT count(*) FROM zvpn.after_hours_alert_mail WHERE submitted_at>now()-interval '30 seconds')) recent,
        ((SELECT count(*) FROM zvpn.mail_delivery_jobs WHERE submitted_at>now()-interval '24 hours') +
         (SELECT count(*) FROM zvpn.access_expiry_reminders WHERE submitted_at>now()-interval '24 hours') + (SELECT count(*) FROM zvpn.access_extension_confirmations WHERE submitted_at>now()-interval '24 hours') + (SELECT count(*) FROM zvpn.access_disable_notifications WHERE submitted_at>now()-interval '24 hours') +
         (SELECT count(*) FROM zvpn.after_hours_alert_mail WHERE submitted_at>now()-interval '24 hours')) daily,
        coalesce(paused_until>now(),false) paused FROM zvpn.mail_sender_control WHERE id=1""")
    result=cursor.fetchone()
    return result['recent']<5 and result['daily']<10000 and not result['paused']


def queue_selected_mail(*, user_ids, actor_id, request_id, source_ip=None):
    ensure_mail_ready()
    ids = sorted({str(UUID(str(value))) for value in user_ids})
    if not 1 <= len(ids) <= 50 or len(ids) != len(user_ids):
        raise MailConflict('Select 1–50 distinct VPN users')
    try:
        with get_connection() as connection:
            with connection.transaction():
                with connection.cursor() as cursor:
                    # Same request key returns the original jobs, including terminal outcomes.
                    cursor.execute('SELECT id,vpn_user_id FROM zvpn.mail_delivery_jobs WHERE actor_id=%s AND request_id=%s ORDER BY vpn_user_id', (actor_id, request_id))
                    previous = cursor.fetchall()
                    if previous:
                        if sorted(str(row['vpn_user_id']) for row in previous) != ids:
                            raise MailConflict('Idempotency-Key was already used for a different selection')
                        return {'job_ids': [str(row['id']) for row in previous]}
                    # Validate the entire selection before inserting any delivery intent.
                    rows = []
                    for user_id in ids:
                        cursor.execute(CREDENTIAL_SELECT, (user_id,))
                        row = cursor.fetchone()
                        if not row:
                            raise MailConflict('A selected user has no current VPN configuration')
                        validate_credential(row)
                        cursor.execute("""SELECT 1 FROM zvpn.bulk_csv_rows r JOIN zvpn.bulk_csv_batches b ON b.id=r.batch_id
                            WHERE r.user_id=%s AND b.action='delete' AND b.status IN ('queued','processing') LIMIT 1""",(row['vpn_user_id'],))
                        if cursor.fetchone():raise MailConflict('This user is queued for deletion; no new mail can be sent')
                        mailbox(row['email_id'])
                        guard_mail_delivery(cursor, row, MailConflict)
                        rows.append(row)
                    jobs = []
                    for row in rows:
                        cursor.execute("""INSERT INTO zvpn.mail_delivery_jobs
                            (request_id,actor_id,vpn_user_id,credential_id,peer_id,credential_version,recipient)
                            VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                            (request_id,actor_id,row['vpn_user_id'],row['credential_id'],row['peer_id'],row['credential_version'],row['email_id']))
                        job_id = cursor.fetchone()['id']
                        jobs.append(str(job_id))
                        audit_event(cursor,actor_console_user_id=actor_id,action='vpn_user.mail.queued',
                                    resource_type='vpn_user',resource_id=row['vpn_user_id'],source_ip=source_ip,
                                    details={'mail_job_id':str(job_id)})
                    return {'job_ids': jobs}
    except UniqueViolation as exc:
        raise MailConflict('A delivery is already queued for this configuration; refresh its status') from exc


def mail_job_status(job_id):
    with get_connection() as connection:
        row = connection.execute("""SELECT id,vpn_user_id,status,detail,recipient,created_at,updated_at
            FROM zvpn.mail_delivery_jobs WHERE id=%s""", (job_id,)).fetchone()
    if row:
        return {key: str(value) if key in ('id','vpn_user_id','created_at','updated_at') else value for key,value in row.items()}
    return None


def process_mail_job():
    # Persist 'sending' before any network submission. A worker crash never auto-resends.
    with get_connection() as connection:
        with connection.transaction():
            with connection.cursor() as cursor:
                cursor.execute("""UPDATE zvpn.mail_delivery_jobs SET status='failed',
                    detail=CASE WHEN creation_job_id IN (
                        SELECT id FROM zvpn.controller_jobs WHERE job_type='vpn_peer.regenerate')
                        THEN 'Configuration regeneration did not succeed; no mail was sent'
                        ELSE 'VPN provisioning failed; no mail was sent' END,updated_at=now()
                    WHERE status='waiting_provisioning' AND creation_job_id IN
                    (SELECT id FROM zvpn.controller_jobs WHERE status IN ('failed','cancelled'))""")
                if not sender_available(cursor):return False
                cursor.execute("""SELECT m.* FROM zvpn.mail_delivery_jobs m
                    LEFT JOIN zvpn.controller_jobs j ON j.id=m.creation_job_id
                    LEFT JOIN zvpn.bulk_csv_batches b ON b.id=m.bulk_batch_id
                    WHERE (m.status='queued' OR (m.status='waiting_provisioning' AND j.status='success'))
                    AND m.available_at<=now() AND (b.id IS NULL OR NOT b.mail_paused)
                    AND NOT EXISTS(SELECT 1 FROM zvpn.bulk_csv_rows d JOIN zvpn.bulk_csv_batches db ON db.id=d.batch_id
                        WHERE d.user_id=m.vpn_user_id AND db.action='delete' AND db.status IN ('queued','processing'))
                    ORDER BY m.created_at LIMIT 1 FOR UPDATE OF m SKIP LOCKED""")
                job = cursor.fetchone()
                if not job:
                    return False
                cursor.execute(CREDENTIAL_SELECT, (job['vpn_user_id'],))
                row = cursor.fetchone()
                prepare_bulk_mail(cursor,row,job)
                try:
                    if not row:
                        raise MailConflict('No current configuration is available')
                    validate_credential(row)
                    if row['email_id'] != job['recipient']:
                        raise MailConflict('The user email changed; mail was not sent')
                    if job['peer_id'] is not None and (job['peer_id'] != row['peer_id']
                            or job['credential_version'] != row['credential_version']):
                        raise MailConflict('The configuration version changed; mail was not sent')
                    if job['credential_id'] and str(job['credential_id']) != str(row['credential_id']):
                        raise MailConflict('The configuration changed after mail was queued')
                except MailConflict as exc:
                    cursor.execute("UPDATE zvpn.mail_delivery_jobs SET status='failed',detail=%s,updated_at=now() WHERE id=%s", (str(exc),job['id']))
                    return True
                cursor.execute("""UPDATE zvpn.mail_delivery_jobs SET status='sending',credential_id=%s,
                    peer_id=%s,credential_version=%s,submitted_at=now(),updated_at=now() WHERE id=%s""",
                    (row['credential_id'],row['peer_id'],row['credential_version'],job['id']))
                job['credential_id'] = row['credential_id']
    submitting = False
    try:
        settings = load_graph_settings()
        key = load_master_key()
        with get_connection() as connection:
            with connection.transaction():
                with connection.cursor() as cursor:
                    cursor.execute(CREDENTIAL_SELECT, (job['vpn_user_id'],))
                    row = cursor.fetchone()
                    prepare_bulk_mail(cursor,row,job)
                    if not row or str(row['credential_id']) != str(job['credential_id']):
                        raise MailConflict('Configuration changed before mail delivery')
                    validate_credential(row)
                    if row['email_id'] != job['recipient']:
                        raise MailConflict('User email changed before mail delivery')
                    plaintext = AESGCM(key).decrypt(bytes(row['nonce']),bytes(row['encrypted_config']),
                                                  credential_aad(row['peer_id'],row['credential_version']))
                    message = build_vpn_message(settings,recipient=job['recipient'],username=row['username'],
                                                config=plaintext,delivery_id=job['id'])
                    submitting = True
                    provider_id = send_graph_message(settings,message)
                    # Only accepted submissions consume the one-time credential.
                    cursor.execute("""UPDATE zvpn.peer_one_time_credentials SET encrypted_config=%s,nonce=%s,
                        delivered_at=now() WHERE id=%s AND delivered_at IS NULL AND revoked_at IS NULL""",
                        (os.urandom(max(len(row['encrypted_config']),32)),os.urandom(12),row['credential_id']))
                    if cursor.rowcount != 1:
                        raise MailOutcomeUnknown('Mail accepted but credential state needs review')
                    cursor.execute("UPDATE zvpn.vpn_peers SET config_delivery_status='delivered' WHERE id=%s", (row['peer_id'],))
                    cursor.execute("""UPDATE zvpn.mail_delivery_jobs SET status='accepted',
                        detail='Microsoft accepted the message for delivery',provider_request_id=%s,updated_at=now() WHERE id=%s""", (provider_id,job['id']))
                    audit_event(cursor,actor_console_user_id=job['actor_id'],action='vpn_user.mail.accepted',
                                resource_type='vpn_user',resource_id=job['vpn_user_id'],details={'mail_job_id':str(job['id'])})
    except MailThrottled as exc:
        with get_connection() as connection:
            connection.execute("""UPDATE zvpn.mail_delivery_jobs SET status='queued',detail=%s,
                available_at=now()+make_interval(secs=>%s),updated_at=now() WHERE id=%s AND status='sending'""",(str(exc),exc.delay,job['id']))
            connection.execute("UPDATE zvpn.mail_sender_control SET paused_until=now()+make_interval(secs=>%s) WHERE id=1",(exc.delay,))
    except (MailRejected,MailConfigurationError,MailConflict) as exc:
        finish_failed(job, 'failed', str(exc))
    except Exception:
        # Never log exception text: provider errors or decrypted data might be present.
        finish_failed(job, 'needs_review' if submitting else 'failed',
                      'Mail outcome is uncertain; review before retrying' if submitting else 'Unable to prepare the VPN mail; no submission was attempted')
    return True


def finish_failed(job, status, detail):
    with get_connection() as connection:
        connection.execute("UPDATE zvpn.mail_delivery_jobs SET status=%s,detail=%s,updated_at=now() WHERE id=%s AND status='sending'",
                           (status,detail[:300],job['id']))
        with connection.cursor() as cursor:
            audit_event(cursor,actor_console_user_id=job['actor_id'],action='vpn_user.mail.'+status,
                        resource_type='vpn_user',resource_id=job['vpn_user_id'],details={'mail_job_id':str(job['id'])})
