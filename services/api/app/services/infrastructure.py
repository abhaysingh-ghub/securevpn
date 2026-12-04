import json
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

SNAPSHOT = Path('/run/infrastructure/health.json')


def present(snapshot, now):
    data = deepcopy(snapshot)
    at = datetime.fromisoformat(data['collected_at'])
    age = (now - at).total_seconds()
    stale = age < -5 or age > 20
    data['stale'] = stale
    data['server_time_utc'] = now.isoformat()
    if stale:
        data['running_containers'] = None
        for component in data['components']:
            component['status'] = 'unknown'
            component['detail'] = 'Monitoring data is stale; use Refresh to retry'
    return data


def get_infrastructure():
    now = datetime.now(timezone.utc)
    try:
        return present(json.loads(SNAPSHOT.read_text()), now)
    except (OSError, ValueError, KeyError, TypeError):
        return dict(collected_at=None, interval_seconds=5, running_containers=None, stale=True,
                    server_time_utc=now.isoformat(), components=[dict(id='collector', name='Infrastructure monitoring',
                    kind='Collector', addresses=[], status='unknown', detail='Monitoring data unavailable')])
