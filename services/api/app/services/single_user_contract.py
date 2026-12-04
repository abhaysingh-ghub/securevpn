"""Pure validation shared by the backend and controller; IPv4 only."""
import ipaddress
import re


class ValidationError(ValueError):
    pass


def text(value, name, maximum, default=None):
    if value is None and default is not None:
        value = default
    if not isinstance(value, str):
        raise ValidationError(f"{name} must be text")
    value = value.strip()
    if not value or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise ValidationError(f"Invalid {name}")
    return value


def only_keys(value, allowed, name):
    if not isinstance(value, dict) or set(value) - set(allowed):
        raise ValidationError(f"Invalid {name} fields")


def routes(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 64:
        raise ValidationError("Supply 1 to 64 IPv4 client routes")
    result = []
    for value in values:
        try:
            network = ipaddress.ip_network(text(value, "client route", 64), strict=False)
        except ValueError as exc:
            raise ValidationError("Invalid IPv4 client route") from exc
        if network.version != 4:
            raise ValidationError("Only IPv4 client routes are supported")
        if str(network) not in result:
            result.append(str(network))
    return result


def integer(value, name, minimum, maximum):
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValidationError(f"Invalid {name}")
    return value


def policy(value, max_rules):
    only_keys(value, ("policy_name", "tunnel_mode", "default_action", "rules", "client_allowed_ips"), "policy")
    mode = value.get("tunnel_mode", "split")
    if mode not in ("split", "full", "restricted_full"):
        raise ValidationError("Invalid tunnel_mode")
    action = value.get("default_action", "allow" if mode == "full" else "drop")
    if action != ("allow" if mode == "full" else "drop"):
        raise ValidationError("full requires default allow; split/restricted_full require default drop")
    raw_rules = value.get("rules", [])
    if not isinstance(raw_rules, list) or len(raw_rules) > max_rules:
        raise ValidationError("Too many or invalid policy rules")
    normalized = []
    for row in raw_rules:
        only_keys(row, ("priority", "destination_type", "destination_value", "protocol", "port_start", "port_end", "action", "enabled"), "rule")
        kind = row.get("destination_type")
        if kind not in ("ip", "cidr"):
            raise ValidationError("Rule destination must be ip or cidr")
        destination = text(row.get("destination_value"), "destination", 64)
        try:
            address = (ipaddress.ip_address(destination) if kind == "ip"
                       else ipaddress.ip_network(destination, strict=False))
        except ValueError as exc:
            raise ValidationError("Invalid rule destination") from exc
        if address.version != 4:
            raise ValidationError("Only IPv4 rule destinations are supported")
        protocol = row.get("protocol", "any")
        if protocol not in ("any", "tcp", "udp", "icmp"):
            raise ValidationError("Invalid rule protocol")
        priority = integer(row.get("priority", 100), "priority", 0, 1000000)
        start, end = row.get("port_start"), row.get("port_end")
        for port in (start, end):
            if port is not None:
                integer(port, "port", 1, 65535)
        if end is not None and (start is None or end < start):
            raise ValidationError("Invalid port range")
        if start is not None and protocol not in ("tcp", "udp"):
            raise ValidationError("Ports require TCP or UDP")
        if row.get("action") not in ("allow", "drop"):
            raise ValidationError("Invalid rule action")
        if row.get("enabled", True) is not True:
            raise ValidationError("Creation accepts enabled rules only")
        normalized.append(dict(priority=priority, destination_type=kind,
            destination_value=str(address), protocol=protocol, port_start=start,
            port_end=end, action=row["action"], enabled=True))
    selected_routes = routes(value.get("client_allowed_ips", ["0.0.0.0/0"] if mode != "split" else None))
    if mode != "split" and selected_routes != ["0.0.0.0/0"]:
        raise ValidationError("Full-tunnel modes require the IPv4 default route")
    if mode == "split":
        if "0.0.0.0/0" in selected_routes:
            raise ValidationError("Use a full-tunnel mode for the default route")
        networks = [ipaddress.ip_network(route) for route in selected_routes]
        for row in normalized:
            if row["action"] != "allow":
                continue
            destination = ipaddress.ip_network(row["destination_value"], strict=False)
            if not any(destination.subnet_of(network) for network in networks):
                raise ValidationError("An allow-rule destination is outside the selected client routes")
    return dict(policy_name=text(value.get("policy_name"), "policy_name", 128, "Single user policy"),
                tunnel_mode=mode, default_action=action, rules=normalized,
                client_allowed_ips=selected_routes)


def request(value, max_rules):
    only_keys(value, ("username", "ip_address", "actual_username", "email_id", "remark", "policy"), "request")
    username = text(value.get("username"), "username", 64)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", username):
        raise ValidationError("Invalid username")
    try:
        address = ipaddress.ip_address(text(value.get("ip_address"), "ip_address", 64))
    except ValueError as exc:
        raise ValidationError("Supply an IPv4 address without a prefix") from exc
    if address.version != 4:
        raise ValidationError("Only IPv4 VPN addresses are supported")
    email = text(value.get("email_id"), "email_id", 254, "NA")
    if email != "NA" and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise ValidationError("Invalid email_id")
    return dict(username=username, ip_address=str(address),
                actual_username=text(value.get("actual_username"), "actual_username", 128, username),
                email_id=email, remark=text(value.get("remark"), "remark", 4096, "NA"),
                policy=policy(value.get("policy"), max_rules))
