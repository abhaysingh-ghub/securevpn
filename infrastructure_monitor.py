"""Publish a local snapshot of the Ubuntu host and SECUREVPN Compose services."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
from tempfile import NamedTemporaryFile
import time


INTERVAL_SECONDS = 10
RUNTIME_SERVICES = ('wireguard', 'executor', 'controller', 'api', 'bulk-worker', 'access-expiry-worker', 'dashboard')
MONITORED_SERVICES = ('postgres', *RUNTIME_SERVICES)


def command_output(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=4).stdout


def cpu_ticks():
    with Path('/proc/stat').open() as stats:
        ticks = [int(value) for value in stats.readline().split()[1:9]]
    return sum(ticks), sum(ticks[3:5])


def cpu_usage(previous, current):
    if previous is None:
        return None
    total = current[0] - previous[0]
    idle = current[1] - previous[1]
    if total <= 0 or not 0 <= idle <= total:
        return None
    return round(100 * (total - idle) / total, 1)


def host_addresses(dashboard_bind):
    try:
        routes = json.loads(command_output('ip', '-j', '-4', 'route', 'show', 'default'))
        devices = {route['dev'] for route in routes if 'dev' in route}
        links = json.loads(command_output('ip', '-details', '-json', '-4', 'address', 'show', 'up', 'scope', 'global'))
    except (OSError, ValueError, subprocess.SubprocessError):
        return []
    assigned = [(link['ifname'], link.get('linkinfo', {}).get('info_kind'), address['local'])
                for link in links for address in link.get('addr_info', []) if 'local' in address]
    primary = [address for device, _, address in assigned if device in devices or address == dashboard_bind]
    candidates = primary or [address for _, kind, address in assigned if kind not in {'bridge', 'veth', 'wireguard'}]
    return list(dict.fromkeys(candidates))


def host_sample(state, dashboard_bind, previous_cpu, current_cpu):
    memory = {}
    with Path('/proc/meminfo').open() as info:
        for line in info:
            name, _, value = line.partition(':')
            if name in ('MemTotal', 'MemAvailable'):
                memory[name] = int(value.split()[0]) * 1024
    os_info = platform.freedesktop_os_release()
    uptime = Path('/proc/uptime').read_text().split()[0]
    disk = shutil.disk_usage(state)
    return {
        'hostname': socket.gethostname(),
        'os_name': os_info['PRETTY_NAME'],
        'addresses': host_addresses(dashboard_bind),
        'cpu_cores': os.cpu_count(),
        'cpu_percent': cpu_usage(previous_cpu, current_cpu),
        'memory_total_bytes': memory['MemTotal'],
        'memory_used_bytes': memory['MemTotal'] - memory['MemAvailable'],
        'disk_total_bytes': disk.total,
        'disk_used_bytes': disk.used,
        'uptime_seconds': int(float(uptime)),
    }


def compose_containers(output):
    output = output.strip()
    if output.startswith('['):
        return json.loads(output)
    return [json.loads(line) for line in output.splitlines() if line.strip()]


def docker_sample(state):
    try:
        output = command_output(
            'docker', 'compose', '--env-file', str(state / 'etc/compose.env'),
            '-f', str(state / 'package/compose.yaml'), 'ps', '--all', '--orphans=false', '--no-trunc', '--format', 'json',
        )
        containers = {row['Service']: row for row in compose_containers(output)
                      if row.get('Project') == 'securevpn' and row.get('Service') in MONITORED_SERVICES}
    except (OSError, ValueError, subprocess.SubprocessError):
        return None

    restarts = {}
    if containers:
        try:
            counts = command_output('docker', 'inspect', '--type', 'container', '--format',
                                    '{{.Id}} {{.RestartCount}}', *(row['ID'] for row in containers.values()))
            restarts = {identifier: int(count) for identifier, count in (line.split() for line in counts.splitlines())}
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    return [
        {'name': name, 'state': containers[name]['State'], 'health': containers[name].get('Health') or None,
         'restarts': restarts.get(containers[name]['ID'])}
        if name in containers else {'name': name, 'state': 'missing', 'health': None, 'restarts': None}
        for name in MONITORED_SERVICES
    ]


def write_snapshot(path, snapshot):
    output = NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False)
    temporary = Path(output.name)
    try:
        with output:
            json.dump(snapshot, output)
            os.fchmod(output.fileno(), 0o644)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('state', type=Path)
    args = parser.parse_args()
    state = args.state
    settings = json.loads((state / 'install.json').read_text())
    previous_cpu = None
    while True:
        started = time.monotonic()
        current_cpu = cpu_ticks()
        host = host_sample(state, settings['dashboard_bind'], previous_cpu, current_cpu)
        services = docker_sample(state)
        write_snapshot(state / 'infrastructure/health.json', {
            'collected_at': datetime.now(timezone.utc).isoformat(),
            'interval_seconds': INTERVAL_SECONDS,
            'vpn_endpoint': settings['endpoint'],
            'host': host,
            'services': services,
        })
        previous_cpu = current_cpu
        time.sleep(max(0, INTERVAL_SECONDS - (time.monotonic() - started)))


if __name__ == '__main__':
    main()
