"""Single mail worker: durable intent, no automatic resend after ambiguity."""
import signal
import time
from pathlib import Path
from app.db import get_connection
from app.services.mail_jobs import process_mail_job
from app.services.expiry_reminders import sync_expiry_reminders, process_expiry_reminder, recover_interrupted_reminders
from app.services.extension_confirmations import process_confirmation,recover_interrupted
from app.services.disable_notifications import process_notification,recover_interrupted as recover_disabled
from app.services.after_hours_alerts import process_after_hours_alert, recover_after_hours_alerts, sync_after_hours_alerts

running = True


def stop(*_args):
    global running
    running = False


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)

# Session advisory lock prevents duplicate workers and makes crash recovery safe.
with get_connection() as owner:
    owner.autocommit = True
    if not owner.execute('SELECT pg_try_advisory_lock(525205) AS acquired').fetchone()['acquired']:
        raise SystemExit('A mail worker is already running')
    owner.execute("""UPDATE zvpn.mail_delivery_jobs SET status='needs_review',
        detail='Mail worker restarted during submission; review before retrying',updated_at=now()
        WHERE status='sending'""")
    recover_interrupted_reminders(owner)
    recover_interrupted(owner)
    recover_disabled(owner)
    recover_after_hours_alerts(owner)
    while running:
        try:
            owner.execute('SELECT 1')
            sync_expiry_reminders()
            sync_after_hours_alerts()
            worked = process_expiry_reminder()
            if not worked: worked = process_notification()
            if not worked: worked = process_confirmation()
            if not worked: worked = process_after_hours_alert()
            if not worked: worked = process_mail_job()
            Path('/tmp/mail-worker-ready').write_text(str(time.time()))
            if not worked:
                time.sleep(2)
        except Exception:
            # Exit on database/worker faults. Restart requires reviewing in-flight sends.
            raise SystemExit('Mail worker stopped after an internal error; inspect job status')
