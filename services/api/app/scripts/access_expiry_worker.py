"""Dedicated server-side expiry coordinator. No browser or mail connection required."""
import logging
import signal
import time
from pathlib import Path
from app.db import get_connection
from app.services.access_expiry import process_expiries, ExpiryConflict

running = True
def stop(*_):
    global running
    running = False
signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)

with get_connection() as owner:
    owner.autocommit = True
    if not owner.execute('SELECT pg_try_advisory_lock(525207) AS acquired').fetchone()['acquired']:
        raise SystemExit('An access expiry coordinator is already running')
    while running:
        try:
            owner.execute('SELECT 1')
            process_expiries()
            Path('/tmp/access-expiry-ready').write_text(str(time.time()))
        except ExpiryConflict:
            Path('/tmp/access-expiry-ready').write_text(str(time.time()))
        except Exception:
            logging.error('Access expiry scan failed; persisted deadlines will be retried')
        time.sleep(2)
