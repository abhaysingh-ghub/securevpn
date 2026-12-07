from datetime import datetime, timezone
import json
from pathlib import Path


SNAPSHOT = Path('/run/infrastructure/health.json')


def present(snapshot, now):
    collected_at = datetime.fromisoformat(snapshot['collected_at'])
    age = (now - collected_at).total_seconds()
    interval = snapshot['interval_seconds']
    stale = age < -5 or age > 2 * interval
    return {
        'collected_at': snapshot['collected_at'],
        'interval_seconds': interval,
        'server_time_utc': now.isoformat(),
        'stale': stale,
        'vpn_endpoint': snapshot['vpn_endpoint'],
        'host': None if stale else snapshot['host'],
        'services': None if stale else snapshot['services'],
    }


def get_infrastructure():
    now = datetime.now(timezone.utc)
    try:
        return present(json.loads(SNAPSHOT.read_text()), now)
    except (OSError, ValueError, KeyError, TypeError):
        return {
            'collected_at': None, 'interval_seconds': 10, 'server_time_utc': now.isoformat(),
            'stale': True, 'vpn_endpoint': None, 'host': None, 'services': None,
        }
