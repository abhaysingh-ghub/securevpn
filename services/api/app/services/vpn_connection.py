"""Validate the connection choice and resolve the managed Azure endpoint."""

import ipaddress
import os

from app.services.single_user_contract import ValidationError


def parse_connection(value):
    if isinstance(value, str):
        choice = value.strip().lower() or 'airtel'
        if choice == 'direct':
            choice = 'airtel'
        if choice in ('airtel', 'failover'):
            return choice
    raise ValidationError('VPN Connection must be Airtel, Failover, or blank.')


def failover_endpoint():
    try:
        address = ipaddress.IPv4Address(os.environ['VPN_FAILOVER_IPV4'])
    except (KeyError, ValueError):
        return None
    return f'{address}:51825' if address.is_global else None


def record_connection(cursor, user_id, choice, actor, source_ip):
    from app.services.admin_common import audit_event

    endpoint = failover_endpoint() if choice == 'failover' else None
    if choice == 'failover' and endpoint is None:
        raise ValidationError('The Azure relay endpoint is not configured.')
    cursor.execute('''UPDATE zvpn.vpn_users SET config_endpoint=%s
        WHERE id=%s AND config_endpoint IS DISTINCT FROM %s''', (endpoint, user_id, endpoint))
    if cursor.rowcount:
        audit_event(cursor, actor_console_user_id=actor, action='vpn_user.connection.updated',
            resource_type='vpn_user', resource_id=user_id, source_ip=source_ip,
            new_values={'vpn_connection': choice, 'config_endpoint': endpoint})
