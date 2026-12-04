"""Read-only next-address suggestion; creation still reserves atomically."""
from ipaddress import IPv4Address, IPv4Network


def choose_next_ip(pool, allocations):
    network = IPv4Network(pool['vpn_cidr'])
    first = max(int(IPv4Address(pool['first_assignable'])), int(network.network_address) + 1)
    last = min(int(IPv4Address(pool['last_assignable'])), int(network.broadcast_address) - 1)
    occupied = {int(IPv4Address(address)) for address in allocations}
    blocked = occupied | {int(IPv4Address(pool['server_ip']))}

    def find(start, end):
        candidate = start
        for address in sorted(value for value in blocked if start <= value <= end):
            if address > candidate:
                break
            candidate = address + 1
        return str(IPv4Address(candidate)) if candidate <= end else None

    # Always reuse the lowest free address within the assignable pool.
    return find(first, last)


def next_available_vpn_ip():
    from app.db import get_connection

    with get_connection() as connection:
        with connection.cursor() as cursor:
            # One statement gives pool settings and reservations one consistent snapshot.
            cursor.execute("""SELECT p.vpn_cidr::text AS vpn_cidr,
                host(p.server_ip) AS server_ip,
                host(p.first_assignable) AS first_assignable,
                host(p.last_assignable) AS last_assignable,
                ARRAY(SELECT host(a.ip_address) FROM zvpn.vpn_ip_allocations a
                      WHERE a.status='active' AND family(a.ip_address)=4) AS allocations
                FROM zvpn.ip_pools p
                WHERE p.pool_name='primary-wireguard-pool' AND p.enabled=true""")
            pool = cursor.fetchone()
    if pool is None:
        return {'next_available_ip': None, 'status': 'no_pool'}
    address = choose_next_ip(pool, pool['allocations'])
    return {'next_available_ip': address, 'status': 'available' if address else 'exhausted'}
