import signal
import time
from pathlib import Path
from app.db import get_connection
from app.services.bulk_csv import process_bulk_batches

running=True
def stop(*_args):
    global running
    running=False
signal.signal(signal.SIGTERM,stop)
signal.signal(signal.SIGINT,stop)
with get_connection() as owner:
    owner.autocommit=True
    if not owner.execute('SELECT pg_try_advisory_lock(525206) acquired').fetchone()['acquired']:
        raise SystemExit('A bulk coordinator is already running')
    while running:
        try:
            owner.execute('SELECT 1')
            worked=process_bulk_batches()
            Path('/tmp/bulk-worker-ready').write_text(str(time.time()))
            time.sleep(.2 if worked else 2)
        except Exception:
            raise SystemExit('Bulk coordinator stopped after an internal error; persisted batch records are retained')
