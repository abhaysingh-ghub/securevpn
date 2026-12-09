#!/usr/bin/env python3
"""Install the SECUREVPN base stack on a fresh Ubuntu server."""

import argparse
import base64
import csv
import getpass
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
from tempfile import NamedTemporaryFile

from infrastructure_monitor import RUNTIME_SERVICES as SERVICES


PACKAGE = Path(__file__).resolve().parent
STATE = Path('/var/lib/securevpn')
VERSION = '0.1.4'
UBUNTU_LTS_VERSIONS = ('24.04', '26.04')
COMPOSE_PROJECT = 'securevpn'
MONITOR_SERVICE = 'securevpn-infrastructure.service'
MONITOR_UNIT = Path('/etc/systemd/system') / MONITOR_SERVICE
IMAGE_NAMES = ('api', 'controller', 'vpn-runtime', 'dashboard')
SHARED_IMAGES = ('postgres:18.6-bookworm',)


def run(*args, capture=False, input_text=None, check=True, cwd=None):
    return subprocess.run(args, check=check, input=input_text, text=True, capture_output=capture, cwd=cwd)


def available(*args):
    try:
        return run(*args, capture=True, check=False).returncode == 0
    except FileNotFoundError:
        return False


def os_release(path=Path('/etc/os-release')):
    result = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        if line and not line.startswith('#') and '=' in line:
            key, value = line.split('=', 1)
            result[key] = value.strip('"\'')
    return result


def target_check(release=None, machine=None):
    release = release if release is not None else os_release()
    machine = machine if machine is not None else platform.machine()
    if release.get('ID') != 'ubuntu' or release.get('VERSION_ID') not in UBUNTU_LTS_VERSIONS:
        detected = release.get('PRETTY_NAME') or release.get('VERSION_ID') or 'unknown distribution'
        raise ValueError(f'Use Ubuntu 24.04 LTS or 26.04 LTS for the pilot. Detected {detected}.')
    if machine not in ('x86_64', 'aarch64', 'amd64', 'arm64'):
        raise ValueError('This package supports only amd64 and arm64.')
    return release.get('PRETTY_NAME') or f"Ubuntu {release['VERSION_ID']} LTS"


def hostname(value):
    value = value.strip().lower().rstrip('.')
    try:
        address = ipaddress.IPv4Address(value)
        if address.is_multicast or address.is_unspecified:
            raise ValueError('Use a unicast IPv4 address or a DNS hostname.')
        return str(address)
    except ipaddress.AddressValueError:
        if not value or len(value) > 253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',
                                                                 piece) for piece in value.split('.')):
            raise ValueError('Use an IPv4 address or DNS hostname without a scheme or port.') from None
        if all(part.isdigit() for part in value.split('.')):
            raise ValueError('Invalid IPv4 address.')
        return value


def port(value):
    if type(value) not in (int, str) or not str(value).isascii() or not str(value).isdigit():
        raise ValueError('Ports must be decimal numbers from 1 to 65535.')
    number = int(value)
    if not 1 <= number <= 65535:
        raise ValueError('Ports must be from 1 to 65535.')
    return number


def ipv4_network(value):
    try:
        return ipaddress.IPv4Network(value, strict=True)
    except (ValueError, TypeError):
        raise ValueError(f'Enter a canonical IPv4 network such as 10.50.0.0/24. Invalid network: {value}') from None


def validate(raw):
    pool = ipv4_network(raw['vpn_cidr'])
    if not 16 <= pool.prefixlen <= 29:
        raise ValueError('Use a VPN client network with a /16 through /29 prefix.')
    if not any(pool.subnet_of(ipv4_network(p)) for p in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        raise ValueError('Use a private IPv4 client network from 10/8, 172.16/12, or 192.168/16.')
    incoming = raw['allowed_networks']
    if isinstance(incoming, str):
        incoming = re.split(r'[\s,]+', incoming.strip())
    if not isinstance(incoming, list) or not incoming or len(incoming) > 64:
        raise ValueError('Supply 1 to 64 allowed IPv4 networks.')
    networks = list(dict.fromkeys(ipv4_network(value) for value in incoming))
    if any(n.prefixlen == 0 or n.overlaps(pool) or n.is_loopback or n.is_multicast for n in networks):
        raise ValueError('Default client destinations cannot be a default route, loopback, multicast, or overlap the VPN pool.')
    username = raw['admin_user']
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', username):
        raise ValueError('The dashboard admin name must use 1 to 64 letters, digits, dots, underscores or hyphens.')
    vpn_host = hostname(raw['vpn_host'])
    vpn_port, ui_port = port(raw['vpn_port']), port(raw['dashboard_port'])
    dashboard_bind = str(ipaddress.IPv4Address(raw['dashboard_bind']))
    if ipaddress.IPv4Address(dashboard_bind).is_multicast:
        raise ValueError('The dashboard listen address must be a local unicast address or 0.0.0.0.')
    return {'vpn_host': vpn_host, 'vpn_port': vpn_port, 'endpoint': f'{vpn_host}:{vpn_port}',
            'vpn_cidr': str(pool), 'vpn_ip': str(pool[1]), 'first_client': str(pool[2]), 'last_client': str(pool[-2]),
            'allowed_networks': [str(n) for n in networks], 'dashboard_name': hostname(raw['dashboard_name']),
            'dashboard_bind': dashboard_bind, 'dashboard_port': ui_port, 'admin_user': username}


def ask(prompt, default=None):
    value = input(f'{prompt}{f" [{default}]" if default is not None else ""}: ').strip()
    return value or default or ''


def wizard():
    print('SECUREVPN base deployment · WireGuard and Dashboard')
    while True:
        answers = {
            'vpn_host': ask('Public VPN IPv4 address or DNS hostname'),
            'vpn_port': ask('Public WireGuard UDP port', '51825'),
            'vpn_cidr': ask('VPN client IPv4 range', '10.91.0.0/24'),
            'allowed_networks': ask('Internal networks allowed by default, comma separated'),
            'dashboard_name': ask('Dashboard DNS name or IPv4 address', 'localhost'),
            'dashboard_bind': ask('Dashboard bind address', '127.0.0.1'),
            'dashboard_port': ask('Dashboard HTTPS port', '8443'),
            'admin_user': ask('Initial dashboard admin username', 'admin'),
        }
        try:
            return validate(answers)
        except ValueError as error:
            print(f'Check the answers. {error}')


def prerequisites(install=False):
    release_name = target_check()
    missing = [pkg for command, pkg in [('ip', 'iproute2'), ('wg', 'wireguard-tools'), ('openssl', 'openssl'),
                                        ('curl', 'curl'), ('docker', 'docker.io')] if not shutil.which(command)]
    if not available('docker', 'compose', 'version'):
        if shutil.which('docker') and available('dpkg-query', '-W', 'docker-ce'):
            missing.append('docker-compose-plugin')
        else:
            missing.append('docker-compose-v2')
    if missing:
        if not install:
            raise ValueError(f'Missing prerequisites: {", ".join(missing)}. Run doctor --install-deps or install them using apt.')
        run('apt-get', 'update')
        run('apt-get', 'install', '-y', '--', *missing)
    if not available('docker', 'info') and install:
        run('systemctl', 'enable', '--now', 'docker')
    if not available('docker', 'info') or not available('docker', 'compose', 'version'):
        raise ValueError('Docker Engine or the Compose plugin is not ready. Verify the daemon and its socket.')
    if shutil.disk_usage('/var/lib').free < 5 * 1024 ** 3:
        raise ValueError('At least 5 GiB of free space under /var/lib is required for a first build.')
    interface = f'svpn{secrets.token_hex(4)}'
    run('ip', 'link', 'add', interface, 'type', 'wireguard')
    run('ip', 'link', 'delete', interface)
    print(f'Prerequisites passed on {release_name}. Docker Compose, disk space, and kernel WireGuard are ready.')


def choose_bridge_networks(occupied):
    bridges = []
    for block in ('198.18.0.0/15', '172.16.0.0/12'):
        for candidate in ipv4_network(block).subnets(new_prefix=28):
            if not any(candidate.overlaps(network) for network in occupied):
                bridges.append(str(candidate))
                if len(bridges) == 3:
                    return bridges
    raise ValueError('Could not allocate three Docker networks without overlapping the configured VPN or host routes.')


def check_network(config):
    pool = ipv4_network(config['vpn_cidr'])
    host_routes = [ipaddress.IPv4Network(route['dst'], strict=False)
                   for route in json.loads(run('ip', '-j', '-4', 'route', 'show', 'table', 'all', capture=True).stdout)
                   if route.get('dst') not in (None, 'default')]
    for existing in host_routes:
        if pool.overlaps(existing):
            raise ValueError(f'The VPN client network overlaps a host route ({existing}). Choose a different pool.')
    occupied = [pool, *map(ipv4_network, config['allowed_networks']), *host_routes]
    docker_networks = run('docker', 'network', 'ls', '-q', capture=True).stdout.split()
    if docker_networks:
        details = json.loads(run('docker', 'network', 'inspect', *docker_networks, capture=True).stdout)
        for network in details:
            for entry in network['IPAM'].get('Config') or []:
                subnet = ipaddress.ip_network(entry['Subnet'])
                if subnet.version != 4:
                    continue
                if subnet.overlaps(pool):
                    raise ValueError(f'The VPN pool overlaps a Docker network ({subnet}). Choose a different pool.')
                occupied.append(subnet)
    for kind, address, number in ((socket.SOCK_DGRAM, '0.0.0.0', config['vpn_port']),
                                  (socket.SOCK_STREAM, config['dashboard_bind'], config['dashboard_port'])):
        try:
            with socket.socket(socket.AF_INET, kind) as check:
                check.bind((address, number))
        except OSError as error:
            raise ValueError(f'{address}:{number} is unavailable. Use a free port on this host.') from error
    config['bridge_db'], config['bridge_ui'], config['bridge_edge'] = choose_bridge_networks(occupied)


def file_write(path, data, mode=0o600, uid=0, gid=0):
    with NamedTemporaryFile(mode='wb', dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            os.fchown(output.fileno(), uid, gid)
            os.fchmod(output.fileno(), mode)
            output.write(data.encode() if isinstance(data, str) else data)
            output.flush()
            os.fsync(output.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    os.replace(temporary, path)


def prepare_files(state, config):
    for name in ('etc', 'secrets', 'wireguard', 'executor', 'tls', 'bootstrap', 'package'):
        (state / name).mkdir(mode=0o700, exist_ok=True)
    (state / 'infrastructure').mkdir(mode=0o755, exist_ok=True)
    socket_dir = state / 'executor'
    os.chown(socket_dir, 0, 10002)
    socket_dir.chmod(0o750)
    for file, uid, gid in (('postgres_admin_password', 999, 999), ('postgres_app_password', 999, 10003),
                           ('postgres_controller_password', 999, 10003), ('controller_credential_master_key', 0, 10003)):
        path = state / 'secrets' / file
        if not path.exists():
            value = base64.b64encode(secrets.token_bytes(32)).decode() if file.endswith('master_key') else secrets.token_urlsafe(40)
            file_write(path, value + '\n', 0o440, uid, gid)

    wg_config = state / 'wireguard/wg0.conf'
    if not wg_config.exists():
        private_key = run('wg', 'genkey', capture=True).stdout.strip()
        prefix = ipv4_network(config['vpn_cidr']).prefixlen
        lines = ['[Interface]', f'Address = {config["vpn_ip"]}/{prefix}', f'ListenPort = {config["vpn_port"]}',
                 f'PrivateKey = {private_key}', 'MTU = 1280',
                 f'PostUp = iptables -t nat -A POSTROUTING -s {config["vpn_cidr"]} -o eth0 -j MASQUERADE',
                 f'PostDown = iptables -t nat -D POSTROUTING -s {config["vpn_cidr"]} -o eth0 -j MASQUERADE']
        file_write(wg_config, '\n'.join(lines) + '\n')

    tls_key, tls_cert = state / 'tls/tls.key', state / 'tls/tls.crt'
    if not tls_key.exists():
        if tls_cert.exists():
            raise ValueError('A dashboard TLS certificate exists without its key. Restore the matching key before continuing.')
        file_write(tls_key, run('openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', capture=True).stdout)
    if not tls_cert.exists():
        dashboard = config['dashboard_name']
        san = f'IP:{dashboard}' if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', dashboard) else f'DNS:{dashboard}'
        certificate = run('openssl', 'req', '-new', '-x509', '-sha256', '-days', '365', '-key', str(tls_key),
                          '-subj', f'/CN={dashboard}', '-addext', f'subjectAltName={san},DNS:localhost,IP:127.0.0.1',
                          capture=True).stdout
        file_write(tls_cert, certificate, 0o644)

    compose_values = {'SECUREVPN_STATE': state, 'SECUREVPN_VERSION': config['version'], 'SECUREVPN_IMAGE_PREFIX': config['image_prefix'],
                      'SECUREVPN_DIRECT_ENDPOINT': config['endpoint'],
                      'SECUREVPN_VPN_PORT': config['vpn_port'], 'SECUREVPN_VPN_CIDR': config['vpn_cidr'],
                      'SECUREVPN_VPN_IP': config['vpn_ip'], 'SECUREVPN_DASHBOARD_BIND': config['dashboard_bind'],
                      'SECUREVPN_DASHBOARD_PORT': config['dashboard_port'], 'SECUREVPN_BRIDGE_DB': config['bridge_db'],
                      'SECUREVPN_BRIDGE_UI': config['bridge_ui'], 'SECUREVPN_BRIDGE_EDGE': config['bridge_edge']}
    file_write(state / 'etc/compose.env', ''.join(f'{key}={value}\n' for key, value in compose_values.items()))
    template = state / 'etc/bulk-template.csv'
    if not template.exists():
        import io
        rows = io.StringIO(newline='')
        writer = csv.writer(rows)
        writer.writerow(['S.No.', 'Username', 'VPN IP Address', 'Actual Username', 'Email ID', 'Client Access Network', 'Remark'])
        writer.writerow([1, 'example.user', config['first_client'], 'Example User', '', ', '.join(config['allowed_networks']), ''])
        file_write(template, rows.getvalue(), 0o644)


def compose(state, *args, build=False, check=True):
    root = state / 'package'
    files = ['-f', str(root / 'compose.yaml')]
    if build:
        files += ['-f', str(root / 'compose.build.yaml')]
    return run('docker', 'compose', '--env-file', str(state / 'etc/compose.env'), *files, *args, check=check, cwd=root)


def stage_package(state):
    root = state / 'package'
    for name in ('compose.yaml', 'compose.build.yaml', 'infrastructure_monitor.py'):
        shutil.copyfile(PACKAGE / name, root / name)
    for name in ('database', 'services'):
        shutil.copytree(PACKAGE / name, root / name, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns('node_modules', 'dist', '__pycache__', '*.pyc', '.env'))


def admin_password(path):
    if path:
        if path.stat().st_mode & 0o077:
            raise ValueError('The admin password file must be mode 0600 or stricter.')
        value = path.read_text(encoding='utf-8').rstrip('\r\n')
    else:
        value = getpass.getpass('Initial dashboard admin password (at least 12 characters): ')
        if value != getpass.getpass('Confirm dashboard admin password: '):
            raise ValueError('The passwords did not match.')
    if len(value) < 12:
        raise ValueError('Use an initial password of at least 12 characters.')
    return value


def seed(state, config, password):
    result = compose(state, 'run', '--rm', '--no-deps', 'database-init', '--check', check=False)
    if result.returncode == 0:
        (state / 'bootstrap/install.json').unlink(missing_ok=True)
        return
    if result.returncode != 3:
        raise ValueError('The database bootstrap status could not be verified. Inspect the database-init message before retrying.')
    bootstrap = state / 'bootstrap/install.json'
    prefix = config['image_prefix']
    if not bootstrap.exists():
        image = f'{prefix}/api:{config["version"]}'
        code = 'from app.core.security import hash_password; import sys; print(hash_password(sys.stdin.read()))'
        password_hash = run('docker', 'run', '--rm', '--network', 'none', '-i', '--entrypoint', 'python', image,
                            '-c', code, input_text=password, capture=True).stdout.strip()
        private_key = next(line.split(' = ', 1)[1] for line in (state/'wireguard/wg0.conf').read_text().splitlines()
                           if line.startswith('PrivateKey = '))
        public_key = run('wg', 'pubkey', input_text=private_key + '\n', capture=True).stdout.strip()
        file_write(bootstrap, json.dumps({**config, 'admin_hash': password_hash, 'vpn_public_key': public_key}))
    compose(state, 'run', '--rm', '--no-deps', 'database-init')
    bootstrap.unlink()


def install_infrastructure_monitor():
    file_write(MONITOR_UNIT, (PACKAGE / 'config' / MONITOR_SERVICE).read_bytes(), mode=0o644)
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', MONITOR_SERVICE)
    run('systemctl', 'restart', MONITOR_SERVICE)


def docker_lines(*args):
    return run('docker', *args, capture=True).stdout.split()


def securevpn_image_repositories(config):
    prefixes = {'securevpn-local', (config or {}).get('image_prefix') or 'securevpn-local'}
    return sorted(f'{prefix}/{name}' for prefix in prefixes for name in IMAGE_NAMES)


def uninstall(args):
    """Remove only SECUREVPN: its containers, volume, networks, images, monitor service and state."""
    label = f'label=com.docker.compose.project={COMPOSE_PROJECT}'
    config = None
    if (STATE / 'install.json').is_file():
        try:
            config = json.loads((STATE / 'install.json').read_text())
        except ValueError:
            print('The saved install.json is unreadable. Default SECUREVPN image names are used.')
    docker_ready = available('docker', 'info')
    if not docker_ready:
        print('Docker is not running or not installed. SECUREVPN containers, volumes, networks and images are skipped.')
    found = STATE.exists() or MONITOR_UNIT.exists()
    if docker_ready:
        found = found or bool(docker_lines('ps', '-aq', '--filter', label) or docker_lines('volume', 'ls', '-q', '--filter', label))
    if not found:
        print('SECUREVPN is not installed on this server. Nothing was removed.')
        return

    print('This permanently removes SECUREVPN from this server:\n'
          '  - SECUREVPN containers, the database volume with all VPN users and policies, and SECUREVPN Docker networks\n'
          '  - SECUREVPN images, and the PostgreSQL image if no other container uses it\n'
          f'  - {MONITOR_SERVICE}\n'
          f'  - {STATE} (WireGuard server keys, TLS certificate, secrets and settings)\n'
          'Docker and all other containers, volumes, networks and images are not changed.\n'
          'Existing VPN client configurations stop working. Back up the state first if you may need it again.')
    if not args.yes and ask("Type 'uninstall' to continue").strip() != 'uninstall':
        print('Uninstall cancelled. Nothing was removed.')
        return

    lock = None
    if (STATE / '.install.lock').is_file():
        import fcntl
        lock = (STATE / '.install.lock').open('a')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lock.close()
            raise ValueError('A SECUREVPN installation is in progress. Let it finish, then run uninstall again.') from None
    try:
        if MONITOR_UNIT.exists():
            run('systemctl', 'disable', '--now', MONITOR_SERVICE, check=False)
            MONITOR_UNIT.unlink()
            run('systemctl', 'daemon-reload')
            run('systemctl', 'reset-failed', MONITOR_SERVICE, check=False)
            print(f'Removed {MONITOR_SERVICE}.')

        if docker_ready:
            for kind, list_args, remove_args in (('containers', ('ps', '-aq'), ('rm', '-f')),
                                                 ('volumes', ('volume', 'ls', '-q'), ('volume', 'rm')),
                                                 ('networks', ('network', 'ls', '-q'), ('network', 'rm'))):
                items = docker_lines(*list_args, '--filter', label)
                if items:
                    run('docker', *remove_args, *items)
                    print(f'Removed {len(items)} SECUREVPN Docker {kind}.')

            images = [image for repository in securevpn_image_repositories(config)
                      for image in docker_lines('image', 'ls', '--format', '{{.Repository}}:{{.Tag}}', repository)
                      if not image.endswith(':<none>')]
            images += [image for image in SHARED_IMAGES if available('docker', 'image', 'inspect', image)]
            for image in images:
                # Without --force, Docker refuses to remove an image that another container still uses.
                if run('docker', 'image', 'rm', image, capture=True, check=False).returncode == 0:
                    print(f'Removed image {image}.')
                else:
                    print(f'Kept image {image} because another container uses it.')

        if STATE.is_symlink():
            raise ValueError(f'{STATE} is a symbolic link. Remove it manually after checking its target.')
        if STATE.exists():
            shutil.rmtree(STATE)
            print(f'Removed {STATE}.')
    finally:
        if lock:
            lock.close()
    print('SECUREVPN was uninstalled. Docker and other workloads were left in place. '
          f'You can delete the package directory {PACKAGE} when you no longer need it.')


def dashboard_status(config):
    address = config['dashboard_bind'] if config['dashboard_bind'] != '0.0.0.0' else '127.0.0.1'
    port_number = config['dashboard_port']
    run('curl', '--noproxy', '*', '--insecure', '--fail', '--silent', '--show-error', '--max-time', '8', '--retry', '5', '--retry-connrefused',
        f'https://{address}:{port_number}/api/v1/health/ready', capture=True)
    print(f'Dashboard and API ready at https://{address}:{port_number}. WireGuard endpoint {config["endpoint"]}.')


def install(args):
    import fcntl

    target_check()
    STATE.mkdir(mode=0o700, exist_ok=True)
    with (STATE / '.install.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('A SECUREVPN installation is already in progress.') from None
        settings = STATE / 'install.json'
        config = json.loads(settings.read_text()) if settings.exists() else None
        if config and (STATE / '.ready').exists():
            compose(STATE, 'up', '-d', '--no-build', '--wait', '--wait-timeout', '120', *SERVICES)
            dashboard_status(config)
            return
        install_deps = args.install_deps or (not args.yes and ask('Install missing prerequisites if required? (yes/no)', 'yes').lower() in ('yes', 'y'))
        prerequisites(install_deps)
        if config is None:
            config = validate(json.loads(args.answers.read_text())) if args.answers else wizard()
            check_network(config)
            config.update({'image_prefix': args.image_prefix or 'securevpn-local', 'version': args.image_version or VERSION})
            print(json.dumps(config, indent=2))
            if not args.yes and ask('Install VPN Server and Dashboard using these settings? (yes/no)', 'no').lower() not in ('yes', 'y'):
                print('Installation cancelled.')
                return
            password = admin_password(args.admin_password_file)
            file_write(settings, json.dumps(config, indent=2))
        else:
            print('Resuming the saved installation settings.')
            password = None
        prepare_files(STATE, config)
        stage_package(STATE)
        if config['image_prefix'] == 'securevpn-local':
            compose(STATE, 'build', 'api', 'controller', 'wireguard', 'dashboard', build=True)
        else:
            compose(STATE, 'pull', 'api', 'controller', 'wireguard', 'dashboard')
        compose(STATE, 'up', '-d', '--wait', '--wait-timeout', '100', 'postgres')
        if password is None and not (STATE / 'bootstrap/install.json').exists():
            result = compose(STATE, 'run', '--rm', '--no-deps', 'database-init', '--check', check=False)
            if result.returncode == 3:
                password = admin_password(args.admin_password_file)
            elif result.returncode != 0:
                raise ValueError('Could not determine the database bootstrap status.')
        seed(STATE, config, password)
        compose(STATE, 'up', '-d', '--no-build', '--wait', '--wait-timeout', '120', *SERVICES)
        dashboard_status(config)
        install_infrastructure_monitor()
        file_write(STATE / '.ready', VERSION + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    doctor = commands.add_parser('doctor', help='Check Ubuntu and runtime prerequisites')
    doctor.add_argument('--install-deps', action='store_true')
    deploy = commands.add_parser('install', help='Run or resume the base install')
    deploy.add_argument('--answers', type=Path, help='Use a JSON answer file instead of the wizard')
    deploy.add_argument('--admin-password-file', type=Path, help='Mode-0600 password file for unattended bootstrap')
    deploy.add_argument('--yes', action='store_true', help='Confirm an unattended install')
    deploy.add_argument('--install-deps', action='store_true')
    deploy.add_argument('--image-prefix', help='Versioned release image prefix such as ghcr.io/example/securevpn')
    deploy.add_argument('--image-version')
    validate_answers = commands.add_parser('plan', help='Validate and show a non-secret answer file without installing')
    validate_answers.add_argument('answers', type=Path)
    commands.add_parser('status', help='Show the base stack and dashboard readiness')
    remove = commands.add_parser('uninstall', help='Remove SECUREVPN and its data, leaving Docker and other containers')
    remove.add_argument('--yes', action='store_true', help='Skip the typed confirmation')
    args = parser.parse_args()
    try:
        if args.command == 'plan':
            print(json.dumps(validate(json.loads(args.answers.read_text())), indent=2))
            return 0
        if not hasattr(os, 'geteuid') or os.geteuid() != 0:
            raise ValueError('Run this command with sudo on the Ubuntu server.')
        if args.command == 'doctor':
            prerequisites(args.install_deps)
        elif args.command == 'install':
            if args.yes and (not args.answers or not args.admin_password_file):
                raise ValueError('--yes requires both --answers and --admin-password-file.')
            if args.image_prefix and not re.fullmatch(r'ghcr\.io/[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*', args.image_prefix):
                raise ValueError('Use a GHCR image prefix such as ghcr.io/example/securevpn.')
            if args.image_prefix and not args.image_version:
                raise ValueError('Use an explicit --image-version with private GHCR images.')
            if args.image_version and not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.-]+)?', args.image_version):
                raise ValueError('Use a version such as 0.1.0.')
            install(args)
        elif args.command == 'uninstall':
            uninstall(args)
        else:
            config = json.loads((STATE / 'install.json').read_text())
            compose(STATE, 'ps')
            dashboard_status(config)
        return 0
    except (EOFError, OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f'SECUREVPN: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
