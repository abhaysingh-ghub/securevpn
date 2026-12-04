import base64
import ipaddress
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import stat
import struct
import time


SOCKET_PATH = os.getenv(
    "EXECUTOR_SOCKET",
    "/run/zvpn-executor/executor.sock",
)

SOCKET_GID = int(
    os.getenv(
        "EXECUTOR_SOCKET_GID",
        "10002",
    )
)

WG_INTERFACE = os.getenv(
    "WG_INTERFACE",
    "wg0",
)

VPN_CIDR = ipaddress.ip_network(
    os.getenv(
        "VPN_CIDR",
        "172.31.0.0/16",
    )
)

SERVER_IP = ipaddress.ip_address(
    os.getenv(
        "VPN_SERVER_IP",
        "172.31.0.1",
    )
)

MAX_REQUEST_BYTES = 16384
COMMAND_TIMEOUT = 5
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
REQUEST_TIMEOUT_SECONDS = 5
OPERATION_TIMEOUT_SECONDS = 45
RESPONSE_TIMEOUT_SECONDS = 5
CONTROLLER_UID = int(os.getenv("EXECUTOR_CONTROLLER_UID", "10002"))
CONTROLLER_GID = int(os.getenv("EXECUTOR_CONTROLLER_GID", "10002"))
if (
    any(value <= 0 or value >= 2**32 or value == 65534
        for value in (CONTROLLER_UID, CONTROLLER_GID))
    or not 0 < SOCKET_GID < 2**32
):
    raise ValueError("Executor identities must be valid dedicated UID/GID values")
operation_deadline = None

running = True
server_socket = None


class ExecutorError(Exception):
    pass


def run_command(arguments):
    command_timeout = COMMAND_TIMEOUT
    if operation_deadline is not None:
        remaining = operation_deadline - time.monotonic()
        if remaining <= 0:
            raise ExecutorError("Executor operation deadline exceeded")
        command_timeout = min(COMMAND_TIMEOUT, remaining)
    try:
        result = subprocess.run(
            arguments,
            capture_output=True,
            text=True,
            check=True,
            timeout=command_timeout,
        )

        return result.stdout.strip()

    except subprocess.CalledProcessError as exc:
        # Never return command stderr: it may contain sensitive input.
        stderr = "WireGuard command failed"

        raise ExecutorError(
            stderr or "WireGuard command failed"
        ) from exc

    except subprocess.TimeoutExpired as exc:
        raise ExecutorError(
            "WireGuard command timed out"
        ) from exc


def validate_public_key(public_key):
    if not isinstance(public_key, str):
        raise ExecutorError(
            "public_key must be a string"
        )

    public_key = public_key.strip()

    try:
        decoded = base64.b64decode(
            public_key,
            validate=True,
        )

    except Exception as exc:
        raise ExecutorError(
            "Invalid WireGuard public key"
        ) from exc

    if len(decoded) != 32:
        raise ExecutorError(
            "Invalid WireGuard public key length"
        )

    return public_key


def validate_vpn_ip(value):
    try:
        address = ipaddress.ip_address(
            str(value).strip()
        )

    except ValueError as exc:
        raise ExecutorError(
            "Invalid VPN IP address"
        ) from exc

    if address.version != 4:
        raise ExecutorError(
            "Only IPv4 VPN addresses are supported"
        )

    if address not in VPN_CIDR:
        raise ExecutorError(
            f"VPN IP {address} is outside {VPN_CIDR}"
        )

    if address == SERVER_IP:
        raise ExecutorError(
            "VPN server IP cannot be assigned to a peer"
        )

    if address == VPN_CIDR.network_address:
        raise ExecutorError(
            "VPN network address cannot be assigned"
        )

    if address == VPN_CIDR.broadcast_address:
        raise ExecutorError(
            "VPN broadcast address cannot be assigned"
        )

    return address


def get_allowed_ip_state():
    output = run_command(
        [
            "wg",
            "show",
            WG_INTERFACE,
            "allowed-ips",
        ]
    )

    state = {}

    if not output:
        return state

    for line in output.splitlines():
        parts = line.split()

        if len(parts) < 2:
            continue

        public_key = parts[0]

        allowed_ips = []

        for value in parts[1:]:
            for item in value.split(","):
                item = item.strip()

                if item:
                    allowed_ips.append(item)

        state[public_key] = allowed_ips

    return state



# ============================================================
# ZVPN_FIREWALL_POLICY_V1
#
# ZeroHackVPN server-side network authorization.
#
# Client AllowedIPs are routing preferences only.
# These firewall rules are the authorization boundary.
#
# The executor accepts normalized policy objects only.
# It never accepts caller-supplied shell commands or arbitrary
# iptables argument arrays.
# ============================================================

FIREWALL_FORWARD_CHAIN = "ZVPN-FORWARD"
FIREWALL_INPUT_CHAIN = "ZVPN-INPUT"
MAX_FIREWALL_POLICY_RULES = 256

# ZVPN_NFTABLES_BACKEND_V1
NFT_FAMILY = "ip"
NFT_TABLE = "zerohackvpn"
NFT_FORWARD_CHAIN = "zvpn_forward"
NFT_INPUT_CHAIN = "zvpn_input"
NFT_FORWARD_DISPATCH = "forward_dispatch"
NFT_INPUT_DISPATCH = "input_dispatch"
NFT_RETURN_DISPATCH = "return_dispatch"
MAX_NFT_SCRIPT_BYTES = 262144

# Values returned by nftables JSON for the conntrack
# expressions generated by:
#   ct state established,related
#   ct direction reply
#
# These are given names here so validation never relies on
# human-readable nft output such as "ct direction reply".
NFT_CT_STATE_ESTABLISHED = 2
NFT_CT_STATE_RELATED = 4
NFT_CT_DIRECTION_REPLY = 1


def run_firewall_command(arguments, check=True):
    """
    Execute iptables without invoking a shell.

    stderr is intentionally never returned to the RPC caller.
    """

    if not isinstance(arguments, list):
        raise ExecutorError(
            "Firewall arguments must be a list"
        )

    if not all(
        isinstance(item, str) and item
        for item in arguments
    ):
        raise ExecutorError(
            "Invalid firewall command arguments"
        )

    command_timeout = COMMAND_TIMEOUT

    if operation_deadline is not None:
        remaining = (
            operation_deadline
            - time.monotonic()
        )

        if remaining <= 0:
            raise ExecutorError(
                "Executor operation deadline exceeded"
            )

        command_timeout = min(
            COMMAND_TIMEOUT,
            remaining,
        )

    try:
        result = subprocess.run(
            ["iptables"] + arguments,
            capture_output=True,
            text=True,
            check=False,
            timeout=command_timeout,
        )

    except subprocess.TimeoutExpired as exc:
        raise ExecutorError(
            "Firewall command timed out"
        ) from exc

    if check and result.returncode != 0:
        raise ExecutorError(
            "Firewall command failed"
        )

    return {
        "returncode": result.returncode,
        "stdout": result.stdout.strip(),
    }


def run_nft_command(arguments, check=True):
    """
    Execute nft without invoking a shell.

    stderr is intentionally never returned to the RPC caller.
    """

    if not isinstance(arguments, list):
        raise ExecutorError(
            "NFT arguments must be a list"
        )

    if not all(
        isinstance(item, str) and item
        for item in arguments
    ):
        raise ExecutorError(
            "Invalid NFT command arguments"
        )

    command_timeout = COMMAND_TIMEOUT

    if operation_deadline is not None:
        remaining = (
            operation_deadline
            - time.monotonic()
        )

        if remaining <= 0:
            raise ExecutorError(
                "Executor operation deadline exceeded"
            )

        command_timeout = min(
            COMMAND_TIMEOUT,
            remaining,
        )

    try:
        result = subprocess.run(
            ["nft"] + arguments,
            capture_output=True,
            text=True,
            check=False,
            timeout=command_timeout,
        )

    except subprocess.TimeoutExpired as exc:
        raise ExecutorError(
            "NFT command timed out"
        ) from exc

    if check and result.returncode != 0:
        raise ExecutorError(
            "NFT command failed"
        )

    return {
        "returncode": result.returncode,
        "stdout": result.stdout.strip(),
    }


def run_nft_script(script, check=True):
    """
    Execute an nft transaction from stdin without a shell.
    """

    if not isinstance(script, str):
        raise ExecutorError(
            "NFT script must be text"
        )

    if not script.strip():
        raise ExecutorError(
            "NFT script must not be empty"
        )

    if len(script.encode("utf-8")) > MAX_NFT_SCRIPT_BYTES:
        raise ExecutorError(
            "NFT script exceeds maximum size"
        )

    command_timeout = COMMAND_TIMEOUT

    if operation_deadline is not None:
        remaining = (
            operation_deadline
            - time.monotonic()
        )

        if remaining <= 0:
            raise ExecutorError(
                "Executor operation deadline exceeded"
            )

        command_timeout = min(
            COMMAND_TIMEOUT,
            remaining,
        )

    try:
        result = subprocess.run(
            ["nft", "-f", "-"],
            input=script,
            capture_output=True,
            text=True,
            check=False,
            timeout=command_timeout,
        )

    except subprocess.TimeoutExpired as exc:
        raise ExecutorError(
            "NFT script timed out"
        ) from exc

    if check and result.returncode != 0:
        raise ExecutorError(
            "NFT script failed"
        )

    return {
        "returncode": result.returncode,
        "stdout": result.stdout.strip(),
    }


def validate_policy_default_action(value):
    if value not in ("allow", "drop"):
        raise ExecutorError(
            "default_action must be allow or drop"
        )

    return value


def validate_policy_rule(rule):
    if not isinstance(rule, dict):
        raise ExecutorError(
            "Policy rule must be an object"
        )

    enabled = rule.get("enabled", True)

    if not isinstance(enabled, bool):
        raise ExecutorError(
            "Policy rule enabled must be boolean"
        )

    priority = rule.get("priority", 100)

    if (
        isinstance(priority, bool)
        or not isinstance(priority, int)
        or priority < 0
        or priority > 1000000
    ):
        raise ExecutorError(
            "Invalid policy rule priority"
        )

    destination_type = rule.get(
        "destination_type"
    )

    if destination_type not in (
        "ip",
        "cidr",
    ):
        raise ExecutorError(
            "Only ip and cidr destinations "
            "are currently enforceable"
        )

    destination_value = rule.get(
        "destination_value"
    )

    try:
        if destination_type == "ip":
            address = ipaddress.ip_address(
                str(destination_value).strip()
            )

            if address.version != 4:
                raise ValueError

            destination = ipaddress.ip_network(
                f"{address}/32",
                strict=False,
            )

        else:
            destination = ipaddress.ip_network(
                str(destination_value).strip(),
                strict=False,
            )

            if destination.version != 4:
                raise ValueError

    except ValueError as exc:
        raise ExecutorError(
            "Invalid IPv4 policy destination"
        ) from exc

    protocol = rule.get(
        "protocol",
        "any",
    )

    if protocol not in (
        "any",
        "tcp",
        "udp",
        "icmp",
    ):
        raise ExecutorError(
            "Invalid policy protocol"
        )

    port_start = rule.get("port_start")
    port_end = rule.get("port_end")

    if port_end is not None and port_start is None:
        raise ExecutorError(
            "port_end requires port_start"
        )

    for value, name in (
        (port_start, "port_start"),
        (port_end, "port_end"),
    ):
        if value is None:
            continue

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 1
            or value > 65535
        ):
            raise ExecutorError(
                f"Invalid {name}"
            )

    if (
        port_start is not None
        and port_end is not None
        and port_end < port_start
    ):
        raise ExecutorError(
            "port_end must be >= port_start"
        )

    if (
        port_start is not None
        and protocol not in ("tcp", "udp")
    ):
        raise ExecutorError(
            "Ports are valid only for tcp or udp"
        )

    action = rule.get("action")

    if action not in (
        "allow",
        "drop",
    ):
        raise ExecutorError(
            "Policy rule action must be "
            "allow or drop"
        )

    return {
        "priority": priority,
        "destination_type":
            destination_type,
        "destination_value":
            str(destination),
        "destination_network":
            destination,
        "protocol": protocol,
        "port_start": port_start,
        "port_end": port_end,
        "action": action,
        "enabled": enabled,
    }


def normalize_firewall_policy_request(request):
    address = validate_vpn_ip(
        request.get("vpn_ip")
    )

    default_action = (
        validate_policy_default_action(
            request.get("default_action")
        )
    )

    rules = request.get("rules")

    if not isinstance(rules, list):
        raise ExecutorError(
            "rules must be a list"
        )

    if len(rules) > MAX_FIREWALL_POLICY_RULES:
        raise ExecutorError(
            "Too many firewall policy rules"
        )

    normalized = [
        validate_policy_rule(rule)
        for rule in rules
    ]

    normalized = [
        rule
        for rule in normalized
        if rule["enabled"]
    ]

    normalized.sort(
        key=lambda item: item["priority"]
    )

    return {
        "vpn_ip": address,
        "default_action":
            default_action,
        "rules": normalized,
    }


def firewall_peer_chain_names(address):
    suffix = f"{int(address):08X}"

    return (
        f"ZVPF-{suffix}",
        f"ZVPI-{suffix}",
    )



def nft_peer_chain_names(address):
    """
    Return deterministic nftables chain names for a VPN peer.

    pf_* : VPN-originated forwarding policy
    pi_* : VPN-to-gateway INPUT policy
    pr_* : established reply return policy
    """

    suffix = f"{int(address):08x}"

    return (
        f"pf_{suffix}",
        f"pi_{suffix}",
        f"pr_{suffix}",
    )



def firewall_chain_exists(chain):
    result = run_firewall_command(
        ["-S", chain],
        check=False,
    )

    return result["returncode"] == 0


def firewall_rule_exists(chain, rule):
    result = run_firewall_command(
        ["-C", chain] + list(rule),
        check=False,
    )

    return result["returncode"] == 0


def ensure_firewall_chain(chain):
    if firewall_chain_exists(chain):
        return

    run_firewall_command(
        ["-N", chain]
    )


def ensure_firewall_rule(
    chain,
    rule,
    *,
    insert=False,
):
    if firewall_rule_exists(
        chain,
        rule,
    ):
        return

    if insert:
        command = [
            "-I",
            chain,
            "1",
        ] + list(rule)

    else:
        command = [
            "-A",
            chain,
        ] + list(rule)

    run_firewall_command(command)


def delete_firewall_rule_all(
    chain,
    rule,
):
    while firewall_rule_exists(
        chain,
        rule,
    ):
        run_firewall_command(
            ["-D", chain] + list(rule)
        )


def compile_policy_rule(rule):
    command = [
        "-d",
        rule["destination_value"],
    ]

    protocol = rule["protocol"]

    if protocol != "any":
        command.extend(
            [
                "-p",
                protocol,
            ]
        )

    port_start = rule["port_start"]
    port_end = rule["port_end"]

    if port_start is not None:
        if (
            port_end is None
            or port_end == port_start
        ):
            port_spec = str(port_start)

        else:
            port_spec = (
                f"{port_start}:{port_end}"
            )

        command.extend(
            [
                "--dport",
                port_spec,
            ]
        )

    target = (
        "ACCEPT"
        if rule["action"] == "allow"
        else "DROP"
    )

    command.extend(
        [
            "-j",
            target,
        ]
    )

    return command


def ensure_firewall_framework():
    ensure_firewall_chain(
        FIREWALL_FORWARD_CHAIN
    )

    ensure_firewall_chain(
        FIREWALL_INPUT_CHAIN
    )

    # Install terminal DROP rules BEFORE attaching the
    # ZeroHackVPN chains to INPUT/FORWARD. This guarantees
    # fail-closed behavior even during first-time bootstrap.
    ensure_firewall_rule(
        FIREWALL_FORWARD_CHAIN,
        ["-j", "DROP"],
    )

    ensure_firewall_rule(
        FIREWALL_INPUT_CHAIN,
        ["-j", "DROP"],
    )

    # Only after both parent chains are fail closed do we
    # insert them ahead of legacy/global firewall rules.
    ensure_firewall_rule(
        "FORWARD",
        [
            "-i",
            WG_INTERFACE,
            "-s",
            str(VPN_CIDR),
            "-j",
            FIREWALL_FORWARD_CHAIN,
        ],
        insert=True,
    )

    ensure_firewall_rule(
        "INPUT",
        [
            "-i",
            WG_INTERFACE,
            "-s",
            str(VPN_CIDR),
            "-j",
            FIREWALL_INPUT_CHAIN,
        ],
        insert=True,
    )


def require_nft_live_framework():
    """
    Require the activated ZeroHackVPN nftables framework
    before a live policy mutation.
    """

    if nft_activation_state() != "active":
        raise ExecutorError(
            "NFT firewall framework is not active"
        )

    validate_nft_activation_framework()

    required_maps = (
        NFT_FORWARD_DISPATCH,
        NFT_INPUT_DISPATCH,
        NFT_RETURN_DISPATCH,
    )

    for map_name in required_maps:
        if not nft_map_exists(
            map_name
        ):
            raise ExecutorError(
                "Required NFT dispatch map is missing"
            )



def nft_direct_return_state(
    address,
    expected_chain=None,
):
    """
    Inspect one destination-keyed return_dispatch element.

    The return map must jump to the deterministic peer return chain.
    """

    address = validate_vpn_ip(
        str(address)
    )

    if expected_chain is None:

        (
            _forward_chain,
            _input_chain,
            expected_chain,
        ) = nft_peer_chain_names(
            address
        )

    return nft_direct_map_target_state(
        NFT_RETURN_DISPATCH,
        address,
        expected_chain,
    )




def build_nft_live_apply_script(
    policy,
    forward_chain,
    input_chain,
    return_chain,
    *,
    forward_chain_exists,
    input_chain_exists,
    return_chain_exists,
    forward_map_state,
    input_map_state,
    return_map_state,
):
    """
    Build one atomic live policy update covering all three peer
    chains and all three dispatch maps.
    """

    valid_states = {
        "missing",
        "match",
        "mismatch",
    }

    for name, state in (
        (
            "forward",
            forward_map_state,
        ),
        (
            "input",
            input_map_state,
        ),
        (
            "return",
            return_map_state,
        ),
    ):

        if state not in valid_states:
            raise ExecutorError(
                f"Invalid {name} map state"
            )

    address = policy["vpn_ip"]

    lines = []

    for chain, exists in (
        (
            forward_chain,
            forward_chain_exists,
        ),
        (
            input_chain,
            input_chain_exists,
        ),
        (
            return_chain,
            return_chain_exists,
        ),
    ):

        if not exists:

            lines.append(
                (
                    f"add chain {NFT_FAMILY} "
                    f"{NFT_TABLE} {chain}"
                )
            )

    (
        peer_script,
        forward_rule_count,
        input_rule_count,
        return_rule_count,
    ) = build_nft_staged_policy_script(
        policy,
        forward_chain,
        input_chain,
        return_chain,
    )

    lines.extend(
        line
        for line in peer_script.splitlines()
        if line.strip()
    )

    for (
        map_name,
        chain,
        state,
    ) in (
        (
            NFT_FORWARD_DISPATCH,
            forward_chain,
            forward_map_state,
        ),
        (
            NFT_INPUT_DISPATCH,
            input_chain,
            input_map_state,
        ),
        (
            NFT_RETURN_DISPATCH,
            return_chain,
            return_map_state,
        ),
    ):

        if state == "mismatch":

            lines.append(
                (
                    f"delete element {NFT_FAMILY} "
                    f"{NFT_TABLE} {map_name} "
                    f"{{ {address} }}"
                )
            )

        if state in (
            "missing",
            "mismatch",
        ):

            lines.append(
                (
                    f"add element {NFT_FAMILY} "
                    f"{NFT_TABLE} {map_name} "
                    f"{{ {address} : jump {chain} }}"
                )
            )

    return (
        "\n".join(lines) + "\n",
        forward_rule_count,
        input_rule_count,
        return_rule_count,
    )




def apply_nft_firewall_policy(request):
    """
    Atomically apply or update one live peer policy.

    Forward, input and return chains are rebuilt in the same nft
    transaction so a policy change immediately affects established
    reply traffic.
    """

    policy = (
        normalize_firewall_policy_request(
            request
        )
    )

    require_nft_live_framework()

    address = policy["vpn_ip"]

    (
        forward_chain,
        input_chain,
        return_chain,
    ) = nft_peer_chain_names(
        address
    )

    forward_state = (
        nft_direct_map_target_state(
            NFT_FORWARD_DISPATCH,
            address,
            forward_chain,
        )
    )

    input_state = (
        nft_direct_map_target_state(
            NFT_INPUT_DISPATCH,
            address,
            input_chain,
        )
    )

    return_state = (
        nft_direct_return_state(
            address,
            return_chain,
        )
    )

    forward_chain_exists = (
        nft_chain_exists(
            forward_chain
        )
    )

    input_chain_exists = (
        nft_chain_exists(
            input_chain
        )
    )

    return_chain_exists = (
        nft_chain_exists(
            return_chain
        )
    )

    for (
        name,
        state,
        exists,
    ) in (
        (
            "forward",
            forward_state,
            forward_chain_exists,
        ),
        (
            "input",
            input_state,
            input_chain_exists,
        ),
        (
            "return",
            return_state,
            return_chain_exists,
        ),
    ):

        if (
            state == "match"
            and not exists
        ):
            raise ExecutorError(
                f"NFT {name} map references a missing peer chain"
            )

    (
        script,
        forward_rule_count,
        input_rule_count,
        return_rule_count,
    ) = build_nft_live_apply_script(
        policy,
        forward_chain,
        input_chain,
        return_chain,
        forward_chain_exists=
            forward_chain_exists,
        input_chain_exists=
            input_chain_exists,
        return_chain_exists=
            return_chain_exists,
        forward_map_state=
            forward_state,
        input_map_state=
            input_state,
        return_map_state=
            return_state,
    )

    run_nft_script(
        script
    )

    final_forward_state = (
        nft_direct_map_target_state(
            NFT_FORWARD_DISPATCH,
            address,
            forward_chain,
        )
    )

    final_input_state = (
        nft_direct_map_target_state(
            NFT_INPUT_DISPATCH,
            address,
            input_chain,
        )
    )

    final_return_state = (
        nft_direct_return_state(
            address,
            return_chain,
        )
    )

    if (
        final_forward_state != "match"
        or final_input_state != "match"
        or final_return_state != "match"
    ):
        raise ExecutorError(
            "NFT live policy map verification failed"
        )

    if not nft_chain_exists(
        return_chain
    ):
        raise ExecutorError(
            "NFT return policy chain is missing after apply"
        )

    return {
        "status":
            "applied",

        "vpn_ip":
            str(address),

        "default_action":
            policy["default_action"],

        "forward_rule_count":
            forward_rule_count,

        "input_rule_count":
            input_rule_count,

        "return_rule_count":
            return_rule_count,

        "forward_map_state":
            final_forward_state,

        "input_map_state":
            final_input_state,

        "return_map_state":
            final_return_state,
    }




def build_nft_live_remove_script(
    address,
    forward_chain,
    input_chain,
    return_chain,
    *,
    forward_map_exists,
    input_map_exists,
    return_map_exists,
    forward_element_exists,
    input_element_exists,
    return_element_exists,
    forward_chain_exists,
    input_chain_exists,
    return_chain_exists,
):
    """
    Atomically detach all three maps before deleting all three
    deterministic peer chains.
    """

    lines = []

    for (
        map_name,
        map_exists,
        element_exists,
    ) in (
        (
            NFT_FORWARD_DISPATCH,
            forward_map_exists,
            forward_element_exists,
        ),
        (
            NFT_INPUT_DISPATCH,
            input_map_exists,
            input_element_exists,
        ),
        (
            NFT_RETURN_DISPATCH,
            return_map_exists,
            return_element_exists,
        ),
    ):

        if (
            map_exists
            and element_exists
        ):

            lines.append(
                (
                    f"delete element {NFT_FAMILY} "
                    f"{NFT_TABLE} {map_name} "
                    f"{{ {address} }}"
                )
            )

    for chain, exists in (
        (
            forward_chain,
            forward_chain_exists,
        ),
        (
            input_chain,
            input_chain_exists,
        ),
        (
            return_chain,
            return_chain_exists,
        ),
    ):

        if exists:

            lines.append(
                (
                    f"flush chain {NFT_FAMILY} "
                    f"{NFT_TABLE} {chain}"
                )
            )

            lines.append(
                (
                    f"delete chain {NFT_FAMILY} "
                    f"{NFT_TABLE} {chain}"
                )
            )

    if not lines:
        return ""

    return "\n".join(lines) + "\n"




def remove_nft_firewall_policy(request):
    """
    Atomically remove a peer from forward/input/return maps and
    delete all three deterministic peer chains.
    """

    address = validate_vpn_ip(
        request.get("vpn_ip")
    )

    if not nft_table_exists():

        return {
            "status":
                "removed",

            "vpn_ip":
                str(address),

            "already_absent":
                True,
        }

    (
        forward_chain,
        input_chain,
        return_chain,
    ) = nft_peer_chain_names(
        address
    )

    forward_map_exists = (
        nft_map_exists(
            NFT_FORWARD_DISPATCH
        )
    )

    input_map_exists = (
        nft_map_exists(
            NFT_INPUT_DISPATCH
        )
    )

    return_map_exists = (
        nft_map_exists(
            NFT_RETURN_DISPATCH
        )
    )

    forward_state = "missing"
    input_state = "missing"
    return_state = "missing"

    if forward_map_exists:

        forward_state = (
            nft_direct_map_target_state(
                NFT_FORWARD_DISPATCH,
                address,
                forward_chain,
            )
        )

    if input_map_exists:

        input_state = (
            nft_direct_map_target_state(
                NFT_INPUT_DISPATCH,
                address,
                input_chain,
            )
        )

    if return_map_exists:

        return_state = (
            nft_direct_return_state(
                address,
                return_chain,
            )
        )

    forward_chain_exists = (
        nft_chain_exists(
            forward_chain
        )
    )

    input_chain_exists = (
        nft_chain_exists(
            input_chain
        )
    )

    return_chain_exists = (
        nft_chain_exists(
            return_chain
        )
    )

    script = build_nft_live_remove_script(
        address,
        forward_chain,
        input_chain,
        return_chain,
        forward_map_exists=
            forward_map_exists,
        input_map_exists=
            input_map_exists,
        return_map_exists=
            return_map_exists,
        forward_element_exists=(
            forward_state
            != "missing"
        ),
        input_element_exists=(
            input_state
            != "missing"
        ),
        return_element_exists=(
            return_state
            != "missing"
        ),
        forward_chain_exists=
            forward_chain_exists,
        input_chain_exists=
            input_chain_exists,
        return_chain_exists=
            return_chain_exists,
    )

    if not script:

        return {
            "status":
                "removed",

            "vpn_ip":
                str(address),

            "already_absent":
                True,
        }

    run_nft_script(
        script
    )

    for (
        map_name,
        chain,
    ) in (
        (
            NFT_FORWARD_DISPATCH,
            forward_chain,
        ),
        (
            NFT_INPUT_DISPATCH,
            input_chain,
        ),
        (
            NFT_RETURN_DISPATCH,
            return_chain,
        ),
    ):

        if (
            nft_map_exists(
                map_name
            )
            and nft_direct_map_target_state(
                map_name,
                address,
                chain,
            )
            != "missing"
        ):

            raise ExecutorError(
                "NFT peer map removal verification failed"
            )

    for chain in (
        forward_chain,
        input_chain,
        return_chain,
    ):

        if nft_chain_exists(
            chain
        ):
            raise ExecutorError(
                "NFT peer chain still exists after removal"
            )

    return {
        "status":
            "removed",

        "vpn_ip":
            str(address),

        "already_absent":
            False,
    }




# ZVPN_FIREWALL_BOOTSTRAP_V1

BOOTSTRAP_FORWARD_SOURCE_COMMENT = (
    "ZVPN_BOOTSTRAP_FORWARD_SOURCE"
)

BOOTSTRAP_FORWARD_DESTINATION_COMMENT = (
    "ZVPN_BOOTSTRAP_FORWARD_DESTINATION"
)

BOOTSTRAP_INPUT_COMMENT = (
    "ZVPN_BOOTSTRAP_INPUT"
)


def firewall_bootstrap_rules():
    """
    Return the exact Executor-managed fail-closed bootstrap
    rules.

    These rules are intentionally separate from the nftables
    per-peer policy framework and from VPN NAT.
    """

    return (
        (
            "FORWARD",
            [
                "-i",
                WG_INTERFACE,
                "-s",
                str(VPN_CIDR),
                "-m",
                "comment",
                "--comment",
                BOOTSTRAP_FORWARD_SOURCE_COMMENT,
                "-j",
                "DROP",
            ],
            BOOTSTRAP_FORWARD_SOURCE_COMMENT,
        ),
        (
            "FORWARD",
            [
                "-o",
                WG_INTERFACE,
                "-d",
                str(VPN_CIDR),
                "-m",
                "comment",
                "--comment",
                BOOTSTRAP_FORWARD_DESTINATION_COMMENT,
                "-j",
                "DROP",
            ],
            BOOTSTRAP_FORWARD_DESTINATION_COMMENT,
        ),
        (
            "INPUT",
            [
                "-i",
                WG_INTERFACE,
                "-s",
                str(VPN_CIDR),
                "-m",
                "comment",
                "--comment",
                BOOTSTRAP_INPUT_COMMENT,
                "-j",
                "DROP",
            ],
            BOOTSTRAP_INPUT_COMMENT,
        ),
    )


def firewall_bootstrap_rule_count(
    chain,
    comment,
):
    """
    Count rules carrying one exact ZeroHackVPN bootstrap
    ownership marker.
    """

    result = run_firewall_command(
        [
            "-S",
            chain,
        ]
    )

    token = (
        "--comment "
        + comment
    )

    quoted_token = (
        '--comment "'
        + comment
        + '"'
    )

    return sum(
        1
        for line in result["stdout"].splitlines()
        if (
            token in line
            or quoted_token in line
        )
    )


def firewall_bootstrap_state():
    """
    Return absent, installed or partial.

    installed requires exactly one copy of each managed
    fail-closed rule.
    """

    counts = {}

    for (
        chain,
        _rule,
        comment,
    ) in firewall_bootstrap_rules():

        counts[comment] = (
            firewall_bootstrap_rule_count(
                chain,
                comment,
            )
        )

    values = list(
        counts.values()
    )

    if all(
        count == 0
        for count in values
    ):
        status = "absent"

    elif all(
        count == 1
        for count in values
    ):
        status = "installed"

    else:
        status = "partial"

    return {
        "status":
            status,

        "forward_source_count":
            counts[
                BOOTSTRAP_FORWARD_SOURCE_COMMENT
            ],

        "forward_destination_count":
            counts[
                BOOTSTRAP_FORWARD_DESTINATION_COMMENT
            ],

        "input_count":
            counts[
                BOOTSTRAP_INPUT_COMMENT
            ],
    }


def operation_reset_firewall_staging(
    request=None,
):
    """
    Rebuild an empty, inactive ZeroHackVPN nft staging
    framework.

    This operation is allowed only while the exact
    fail-closed bootstrap is installed. It therefore
    cannot create a traffic authorization gap while
    replacing stale staged state.
    """

    bootstrap = firewall_bootstrap_state()

    if bootstrap["status"] != "installed":
        raise ExecutorError(
            "Firewall bootstrap must be exactly installed "
            "before resetting nft staging"
        )

    if nft_table_exists():
        run_nft_script(
            (
                f"delete table "
                f"{NFT_FAMILY} "
                f"{NFT_TABLE}\n"
            )
        )

    ensure_nft_staging_framework()

    if nft_activation_state() != "inactive":
        raise ExecutorError(
            "Reset nft staging framework unexpectedly active"
        )

    expected_digest = nft_peer_set_digest(
        set()
    )

    readiness = validate_activation_readiness(
        {
            "expected_peer_count":
                0,

            "expected_peer_digest":
                expected_digest,
        }
    )

    if readiness["status"] != "ready":
        raise ExecutorError(
            "Reset nft staging framework is not empty"
        )

    return {
        "status":
            "reset",

        "bootstrap_status":
            bootstrap["status"],

        "staged_peer_count":
            readiness[
                "staged_peer_count"
            ],

        "staged_peer_digest":
            readiness[
                "staged_peer_digest"
            ],

        "activation_state":
            "inactive",
    }



def operation_firewall_bootstrap_state(
    request=None,
):
    """
    Read-only bootstrap firewall state.
    """

    return firewall_bootstrap_state()


def operation_install_firewall_bootstrap(
    request=None,
):
    """
    Idempotently converge to the exact three-rule
    fail-closed bootstrap state.

    Missing blockers may be installed safely.

    Duplicate managed blockers are treated as corruption
    and are never silently deleted here.
    """

    before = firewall_bootstrap_state()

    if (
        before["forward_source_count"] > 1
        or before["forward_destination_count"] > 1
        or before["input_count"] > 1
    ):
        raise ExecutorError(
            "Duplicate firewall bootstrap rules detected"
        )

    for (
        chain,
        rule,
        comment,
    ) in firewall_bootstrap_rules():

        if (
            before["forward_source_count"]
            if comment
            == BOOTSTRAP_FORWARD_SOURCE_COMMENT
            else
            before["forward_destination_count"]
            if comment
            == BOOTSTRAP_FORWARD_DESTINATION_COMMENT
            else
            before["input_count"]
        ) == 0:

            run_firewall_command(
                [
                    "-I",
                    chain,
                    "1",
                ]
                + rule
            )

    after = firewall_bootstrap_state()

    if after["status"] != "installed":
        raise ExecutorError(
            "Firewall bootstrap installation verification failed"
        )

    return {
        "status":
            "installed",

        "already_installed":
            before["status"]
            == "installed",

        "forward_source_count":
            after[
                "forward_source_count"
            ],

        "forward_destination_count":
            after[
                "forward_destination_count"
            ],

        "input_count":
            after[
                "input_count"
            ],
    }


def validate_firewall_bootstrap_release(
    request,
):
    """
    Perform every safety gate before bootstrap removal.

    No bootstrap rule is removed unless:
      - exact bootstrap state is installed
      - nft framework is active
      - nft framework structure validates
      - staged peer set matches caller-supplied expected
        peer count and digest
    """

    if not isinstance(
        request,
        dict,
    ):
        raise ExecutorError(
            "Bootstrap release request must be an object"
        )

    if (
        "expected_peer_count"
        not in request
        or "expected_peer_digest"
        not in request
    ):
        raise ExecutorError(
            "Bootstrap release requires expected peer state"
        )

    state = firewall_bootstrap_state()

    if state["status"] != "installed":
        raise ExecutorError(
            "Firewall bootstrap is not exactly installed"
        )

    if nft_activation_state() != "active":
        raise ExecutorError(
            "NFT firewall framework is not active"
        )

    validation = (
        validate_nft_activation_framework()
    )

    if validation["status"] != "active":
        raise ExecutorError(
            "NFT firewall framework validation failed"
        )

    readiness = (
        validate_activation_readiness(
            request
        )
    )

    if readiness["status"] != "ready":
        raise ExecutorError(
            "NFT firewall policy readiness failed"
        )

    return {
        "bootstrap_state":
            state,

        "framework_status":
            validation["status"],

        "readiness_status":
            readiness["status"],
    }


def operation_release_firewall_bootstrap(
    request,
):
    """
    Release only the exact Executor-managed bootstrap
    blockers, after all nft policy safety gates pass.
    """

    state = firewall_bootstrap_state()

    if state["status"] == "absent":
        return {
            "status":
                "released",

            "already_absent":
                True,

            "forward_source_count":
                0,

            "forward_destination_count":
                0,

            "input_count":
                0,
        }

    gates = (
        validate_firewall_bootstrap_release(
            request
        )
    )

    for (
        chain,
        rule,
        _comment,
    ) in firewall_bootstrap_rules():

        run_firewall_command(
            [
                "-D",
                chain,
            ]
            + rule
        )

    after = firewall_bootstrap_state()

    if after["status"] != "absent":
        raise ExecutorError(
            "Firewall bootstrap release verification failed"
        )

    return {
        "status":
            "released",

        "already_absent":
            False,

        "framework_status":
            gates[
                "framework_status"
            ],

        "readiness_status":
            gates[
                "readiness_status"
            ],

        "forward_source_count":
            after[
                "forward_source_count"
            ],

        "forward_destination_count":
            after[
                "forward_destination_count"
            ],

        "input_count":
            after[
                "input_count"
            ],
    }



def operation_apply_firewall_policy(request):
    """
    Public Executor RPC entry point for applying a VPN
    destination-access policy through the nftables backend.
    """

    return apply_nft_firewall_policy(
        request
    )


def operation_remove_firewall_policy(request):
    """
    Public Executor RPC entry point for removing a VPN
    destination-access policy through the nftables backend.
    """

    return remove_nft_firewall_policy(
        request
    )


def nft_table_exists():
    result = run_nft_command(
        [
            "list",
            "table",
            NFT_FAMILY,
            NFT_TABLE,
        ],
        check=False,
    )

    return result["returncode"] == 0


def nft_chain_exists(chain):
    result = run_nft_command(
        [
            "list",
            "chain",
            NFT_FAMILY,
            NFT_TABLE,
            chain,
        ],
        check=False,
    )

    return result["returncode"] == 0


def nft_map_exists(map_name):
    result = run_nft_command(
        [
            "list",
            "map",
            NFT_FAMILY,
            NFT_TABLE,
            map_name,
        ],
        check=False,
    )

    return result["returncode"] == 0


def ensure_nft_staging_framework():
    """
    Create staging-only nft objects.

    No base-chain hook is created here.
    Therefore staging cannot affect packet flow.
    """

    if not nft_table_exists():
        run_nft_command(
            [
                "add",
                "table",
                NFT_FAMILY,
                NFT_TABLE,
            ]
        )

    if not nft_map_exists(
        NFT_FORWARD_DISPATCH
    ):
        run_nft_script(
            (
                f"add map {NFT_FAMILY} "
                f"{NFT_TABLE} "
                f"{NFT_FORWARD_DISPATCH} "
                "{ type ipv4_addr : verdict; }\n"
            )
        )

    if not nft_map_exists(
        NFT_INPUT_DISPATCH
    ):
        run_nft_script(
            (
                f"add map {NFT_FAMILY} "
                f"{NFT_TABLE} "
                f"{NFT_INPUT_DISPATCH} "
                "{ type ipv4_addr : verdict; }\n"
            )
        )

    if not nft_map_exists(
        NFT_RETURN_DISPATCH
    ):
        run_nft_script(
            (
                f"add map {NFT_FAMILY} "
                f"{NFT_TABLE} "
                f"{NFT_RETURN_DISPATCH} "
                "{ type ipv4_addr : verdict; }\n"
            )
        )


def ensure_nft_peer_chain(chain):
    if nft_chain_exists(chain):
        return

    run_nft_command(
        [
            "add",
            "chain",
            NFT_FAMILY,
            NFT_TABLE,
            chain,
        ]
    )


def compile_nft_policy_rule(rule):
    """
    Compile one already-normalized rule to nft syntax.
    """

    parts = [
        "ip",
        "daddr",
        rule["destination_value"],
    ]

    protocol = rule["protocol"]

    port_start = rule["port_start"]
    port_end = rule["port_end"]

    if protocol in ("tcp", "udp"):
        if port_start is None:
            parts.extend(
                [
                    "meta",
                    "l4proto",
                    protocol,
                ]
            )

        else:
            if (
                port_end is None
                or port_end == port_start
            ):
                port_spec = str(
                    port_start
                )

            else:
                port_spec = (
                    f"{port_start}-{port_end}"
                )

            parts.extend(
                [
                    protocol,
                    "dport",
                    port_spec,
                ]
            )

    elif protocol == "icmp":
        parts.extend(
            [
                "meta",
                "l4proto",
                "icmp",
            ]
        )

    parts.append(
        "accept"
        if rule["action"] == "allow"
        else "drop"
    )

    return " ".join(parts)


def compile_nft_return_policy_rule(rule):
    """
    Compile one normalized outbound destination rule into its
    established-reply equivalent.

    Outbound:
        destination address -> ip daddr
        destination TCP/UDP port -> dport

    Reply:
        original destination -> ip saddr
        original destination port -> sport

    The base forward chain already limits this return path to
    conntrack ESTABLISHED/RELATED packets in reply direction.
    """

    parts = [
        "ip",
        "saddr",
        rule["destination_value"],
    ]

    protocol = rule["protocol"]

    port_start = rule["port_start"]
    port_end = rule["port_end"]

    if protocol in ("tcp", "udp"):

        if port_start is None:

            parts.extend(
                [
                    "meta",
                    "l4proto",
                    protocol,
                ]
            )

        else:

            if (
                port_end is None
                or port_end == port_start
            ):

                port_spec = str(
                    port_start
                )

            else:

                port_spec = (
                    f"{port_start}-{port_end}"
                )

            parts.extend(
                [
                    protocol,
                    "sport",
                    port_spec,
                ]
            )

    elif protocol == "icmp":

        parts.extend(
            [
                "meta",
                "l4proto",
                "icmp",
            ]
        )

    parts.append(
        "accept"
        if rule["action"] == "allow"
        else "drop"
    )

    return " ".join(parts)




def build_nft_staged_policy_script(
    policy,
    forward_chain,
    input_chain,
    return_chain,
):
    """
    Build one transactional three-chain peer policy update.

    All chains are ordinary chains and therefore do not activate
    enforcement by themselves.
    """

    lines = [
        (
            f"flush chain {NFT_FAMILY} "
            f"{NFT_TABLE} {forward_chain}"
        ),
        (
            f"flush chain {NFT_FAMILY} "
            f"{NFT_TABLE} {input_chain}"
        ),
        (
            f"flush chain {NFT_FAMILY} "
            f"{NFT_TABLE} {return_chain}"
        ),
    ]

    forward_rule_count = 0
    input_rule_count = 0
    return_rule_count = 0

    for rule in policy["rules"]:

        compiled_forward = (
            compile_nft_policy_rule(
                rule
            )
        )

        compiled_return = (
            compile_nft_return_policy_rule(
                rule
            )
        )

        lines.append(
            (
                f"add rule {NFT_FAMILY} "
                f"{NFT_TABLE} {forward_chain} "
                f"{compiled_forward}"
            )
        )

        forward_rule_count += 1

        lines.append(
            (
                f"add rule {NFT_FAMILY} "
                f"{NFT_TABLE} {return_chain} "
                f"{compiled_return}"
            )
        )

        return_rule_count += 1

        # Gateway authorization remains INPUT-only.
        # Broad VPN CIDRs never implicitly expose the gateway.
        if (
            rule["destination_type"] == "ip"
            and rule[
                "destination_network"
            ].prefixlen == 32
            and rule[
                "destination_network"
            ].network_address
            == SERVER_IP
        ):

            lines.append(
                (
                    f"add rule {NFT_FAMILY} "
                    f"{NFT_TABLE} {input_chain} "
                    f"{compiled_forward}"
                )
            )

            input_rule_count += 1

    peer_default = (
        "accept"
        if policy["default_action"]
        == "allow"
        else "drop"
    )

    lines.append(
        (
            f"add rule {NFT_FAMILY} "
            f"{NFT_TABLE} {forward_chain} "
            f"{peer_default}"
        )
    )

    # Return default mirrors forwarded policy default.
    #
    # With default DROP:
    #   only reply sources matching allowed destinations survive.
    #
    # With default ALLOW:
    #   explicit DROP rules are still mirrored before terminal ACCEPT.
    lines.append(
        (
            f"add rule {NFT_FAMILY} "
            f"{NFT_TABLE} {return_chain} "
            f"{peer_default}"
        )
    )

    # Gateway INPUT remains independently fail closed.
    lines.append(
        (
            f"add rule {NFT_FAMILY} "
            f"{NFT_TABLE} {input_chain} "
            "drop"
        )
    )

    return (
        "\n".join(lines) + "\n",
        forward_rule_count,
        input_rule_count,
        return_rule_count,
    )



def stage_nft_dispatch_entry(
    address,
    map_name,
    chain,
):
    """
    Replace one staging map element.

    The staging maps are not attached to packet hooks.
    """

    delete_result = run_nft_script(
        (
            f"delete element {NFT_FAMILY} "
            f"{NFT_TABLE} {map_name} "
            f"{{ {address} }}\n"
        ),
        check=False,
    )

    # Missing element is expected on first staging.
    del delete_result

    run_nft_script(
        (
            f"add element {NFT_FAMILY} "
            f"{NFT_TABLE} {map_name} "
            f"{{ {address} : jump {chain} }}\n"
        )
    )


def nft_peer_set_digest(addresses):
    """
    Return a deterministic SHA-256 digest for a set of VPN IPv4 addresses.
    """

    normalized = sorted(
        str(
            validate_vpn_ip(address)
        )
        for address in addresses
    )

    payload = (
        "\n".join(normalized)
        + "\n"
    ).encode("ascii")

    return hashlib.sha256(
        payload
    ).hexdigest()


def nft_direct_map_target_state(
    map_name,
    address,
    expected_chain,
):
    """
    Inspect one verdict-map key without scanning the complete map.

    Returns:
        missing
        match
        mismatch
    """

    address = validate_vpn_ip(
        str(address)
    )

    if (
        not isinstance(expected_chain, str)
        or not expected_chain
    ):
        raise ExecutorError(
            "Invalid expected NFT chain"
        )

    result = run_nft_command(
        [
            "-n",
            "get",
            "element",
            NFT_FAMILY,
            NFT_TABLE,
            map_name,
            (
                "{ "
                + str(address)
                + " }"
            ),
        ],
        check=False,
    )

    if result["returncode"] != 0:
        return "missing"

    expected_fragment = (
        str(address)
        + " : jump "
        + expected_chain
    )

    if expected_fragment in result["stdout"]:
        return "match"

    if str(address) in result["stdout"]:
        return "mismatch"

    raise ExecutorError(
        "NFT direct map lookup returned unexpected output"
    )


def nft_map_peer_targets(map_name):
    """
    Return a validated mapping:

        VPN IPv4 address -> nft jump target chain

    The structure is read from nftables JSON output rather
    than human-readable nft rendering.
    """

    document = nft_json_document(
        [
            "list",
            "map",
            NFT_FAMILY,
            NFT_TABLE,
            map_name,
        ]
    )

    map_objects = [
        item["map"]
        for item in document["nftables"]
        if (
            isinstance(item, dict)
            and isinstance(
                item.get("map"),
                dict,
            )
        )
    ]

    if len(map_objects) != 1:
        raise ExecutorError(
            "NFT verdict map metadata is invalid"
        )

    map_object = map_objects[0]

    expected_metadata = {
        "family": NFT_FAMILY,
        "table": NFT_TABLE,
        "name": map_name,
        "type": "ipv4_addr",
        "map": "verdict",
    }

    for key, value in expected_metadata.items():
        if map_object.get(key) != value:
            raise ExecutorError(
                "NFT verdict map metadata validation failed"
            )

    elements = map_object.get(
        "elem",
        [],
    )

    if not isinstance(elements, list):
        raise ExecutorError(
            "NFT verdict map elements are invalid"
        )

    targets = {}

    for element in elements:
        if (
            not isinstance(element, list)
            or len(element) != 2
        ):
            raise ExecutorError(
                "NFT verdict map element is invalid"
            )

        raw_address, raw_verdict = element

        address = validate_vpn_ip(
            raw_address
        )

        if not isinstance(
            raw_verdict,
            dict,
        ):
            raise ExecutorError(
                "NFT verdict map verdict is invalid"
            )

        jump = raw_verdict.get(
            "jump"
        )

        if not isinstance(jump, dict):
            raise ExecutorError(
                "NFT verdict map must use jump verdicts"
            )

        target = jump.get(
            "target"
        )

        if (
            not isinstance(target, str)
            or not target
        ):
            raise ExecutorError(
                "NFT verdict map jump target is invalid"
            )

        address_text = str(
            address
        )

        if address_text in targets:
            raise ExecutorError(
                "Duplicate NFT verdict map address"
            )

        targets[
            address_text
        ] = target

    return targets



def nft_return_map_peer_addresses():
    """
    Return VPN addresses represented in return_dispatch.

    return_dispatch now contains jump verdicts to deterministic
    per-peer return chains rather than direct ACCEPT verdicts.
    """

    return set(
        nft_map_peer_targets(
            NFT_RETURN_DISPATCH
        )
    )




def validate_nft_map_target_integrity(
    forward_targets,
    input_targets,
    return_targets,
):
    """
    Ensure every peer has all three deterministic chain targets.
    """

    for value in (
        forward_targets,
        input_targets,
        return_targets,
    ):
        if not isinstance(
            value,
            dict,
        ):
            raise ExecutorError(
                "NFT map target data is invalid"
            )

    if not (
        set(forward_targets)
        == set(input_targets)
        == set(return_targets)
    ):
        raise ExecutorError(
            "NFT verdict maps do not contain identical peers"
        )

    for address_text in sorted(
        forward_targets
    ):

        address = validate_vpn_ip(
            address_text
        )

        (
            expected_forward,
            expected_input,
            expected_return,
        ) = nft_peer_chain_names(
            address
        )

        if (
            forward_targets[
                address_text
            ]
            != expected_forward
        ):
            raise ExecutorError(
                "NFT forward verdict map target is invalid"
            )

        if (
            input_targets[
                address_text
            ]
            != expected_input
        ):
            raise ExecutorError(
                "NFT input verdict map target is invalid"
            )

        if (
            return_targets[
                address_text
            ]
            != expected_return
        ):
            raise ExecutorError(
                "NFT return verdict map target is invalid"
            )

    return True



def nft_map_peer_addresses(map_name):
    """
    Read staged IPv4 keys from one ZeroHackVPN verdict map.

    Only validated VPN addresses are returned.
    """

    result = run_nft_command(
        [
            "-n",
            "list",
            "map",
            NFT_FAMILY,
            NFT_TABLE,
            map_name,
        ]
    )

    addresses = set()

    # nft's human-readable map output contains tokens such as:
    # 172.31.0.4 : jump pf_ac1f0004
    #
    # We do not trust arbitrary text as addresses: every candidate
    # is parsed and passed through validate_vpn_ip().
    for raw_token in (
        result["stdout"]
        .replace("{", " ")
        .replace("}", " ")
        .replace(",", " ")
        .replace(";", " ")
        .split()
    ):
        token = raw_token.rstrip(":")

        try:
            address = ipaddress.ip_address(
                token
            )

        except ValueError:
            continue

        if address.version != 4:
            continue

        try:
            validated = validate_vpn_ip(
                str(address)
            )

        except ExecutorError:
            continue

        addresses.add(
            str(validated)
        )

    return addresses



def validate_activation_readiness(request):
    """
    Verify that forward, input and return maps contain exactly the
    peer set expected by the Controller and point to deterministic
    peer chains.
    """

    expected_count = request.get(
        "expected_peer_count"
    )

    if (
        isinstance(expected_count, bool)
        or not isinstance(expected_count, int)
        or expected_count < 0
        or expected_count > 65533
    ):
        raise ExecutorError(
            "Invalid expected_peer_count"
        )

    expected_digest = request.get(
        "expected_peer_digest"
    )

    if (
        not isinstance(
            expected_digest,
            str,
        )
        or len(expected_digest) != 64
        or any(
            character
            not in "0123456789abcdef"
            for character in expected_digest
        )
    ):
        raise ExecutorError(
            "Invalid expected_peer_digest"
        )

    if not nft_table_exists():
        raise ExecutorError(
            "NFT staging table is missing"
        )

    for map_name in (
        NFT_FORWARD_DISPATCH,
        NFT_INPUT_DISPATCH,
        NFT_RETURN_DISPATCH,
    ):

        if not nft_map_exists(
            map_name
        ):
            raise ExecutorError(
                "Required NFT staging map is missing"
            )

    forward_targets = (
        nft_map_peer_targets(
            NFT_FORWARD_DISPATCH
        )
    )

    input_targets = (
        nft_map_peer_targets(
            NFT_INPUT_DISPATCH
        )
    )

    return_targets = (
        nft_map_peer_targets(
            NFT_RETURN_DISPATCH
        )
    )

    validate_nft_map_target_integrity(
        forward_targets,
        input_targets,
        return_targets,
    )

    addresses = set(
        forward_targets
    )

    actual_count = len(
        addresses
    )

    if actual_count != expected_count:
        raise ExecutorError(
            "NFT staged peer count does not match expected count"
        )

    actual_digest = (
        nft_peer_set_digest(
            addresses
        )
    )

    if actual_digest != expected_digest:
        raise ExecutorError(
            "NFT staged peer digest does not match expected digest"
        )

    return {
        "status":
            "ready",

        "staged_peer_count":
            actual_count,

        "staged_peer_digest":
            actual_digest,
    }



def nft_activation_chain_text(chain):
    result = run_nft_command(
        [
            "-n",
            "list",
            "chain",
            NFT_FAMILY,
            NFT_TABLE,
            chain,
        ]
    )

    return result["stdout"]


def nft_activation_state():
    """
    Return inactive, active, or raise on partial activation.
    """

    forward_exists = nft_chain_exists(
        NFT_FORWARD_CHAIN
    )

    input_exists = nft_chain_exists(
        NFT_INPUT_CHAIN
    )

    if (
        not forward_exists
        and not input_exists
    ):
        return "inactive"

    if (
        forward_exists
        != input_exists
    ):
        raise ExecutorError(
            "NFT activation framework is partially installed"
        )

    return "active"


def nft_json_document(arguments):
    """
    Execute nft in JSON/numeric mode and decode the document.
    """

    result = run_nft_command(
        [
            "-j",
            "-n",
        ] + list(arguments)
    )

    try:
        document = json.loads(
            result["stdout"]
        )

    except (
        ValueError,
        TypeError,
    ) as exc:
        raise ExecutorError(
            "Invalid NFT JSON response"
        ) from exc

    if (
        not isinstance(document, dict)
        or not isinstance(
            document.get("nftables"),
            list,
        )
    ):
        raise ExecutorError(
            "Invalid NFT JSON document"
        )

    return document


def nft_json_chain_snapshot(chain):
    """
    Return the chain metadata object and ordered rule list.
    """

    document = nft_json_document(
        [
            "list",
            "chain",
            NFT_FAMILY,
            NFT_TABLE,
            chain,
        ]
    )

    chain_objects = [
        item["chain"]
        for item in document["nftables"]
        if (
            isinstance(item, dict)
            and isinstance(
                item.get("chain"),
                dict,
            )
        )
    ]

    rules = [
        item["rule"]
        for item in document["nftables"]
        if (
            isinstance(item, dict)
            and isinstance(
                item.get("rule"),
                dict,
            )
        )
    ]

    if len(chain_objects) != 1:
        raise ExecutorError(
            "NFT chain metadata is invalid"
        )

    return {
        "chain": chain_objects[0],
        "rules": rules,
    }


def nft_rule_expressions(rule):
    expressions = rule.get(
        "expr"
    )

    if not isinstance(
        expressions,
        list,
    ):
        raise ExecutorError(
            "NFT rule expression list is invalid"
        )

    return expressions


def nft_rule_has_meta_match(
    rule,
    key,
    value,
):
    for expression in nft_rule_expressions(
        rule
    ):
        match = expression.get(
            "match"
        )

        if not isinstance(match, dict):
            continue

        left = match.get(
            "left"
        )

        if not isinstance(left, dict):
            continue

        meta = left.get(
            "meta"
        )

        if (
            isinstance(meta, dict)
            and meta.get("key") == key
            and match.get("op") == "=="
            and match.get("right") == value
        ):
            return True

    return False


def nft_rule_has_ipv4_prefix_match(
    rule,
    field,
    network,
):
    expected_network = (
        ipaddress.ip_network(
            network,
            strict=False,
        )
    )

    for expression in nft_rule_expressions(
        rule
    ):
        match = expression.get(
            "match"
        )

        if not isinstance(match, dict):
            continue

        left = match.get(
            "left"
        )

        if not isinstance(left, dict):
            continue

        payload = left.get(
            "payload"
        )

        right = match.get(
            "right"
        )

        if not isinstance(
            right,
            dict,
        ):
            continue

        prefix = right.get(
            "prefix"
        )

        if (
            isinstance(payload, dict)
            and payload.get("protocol")
                == "ip"
            and payload.get("field")
                == field
            and match.get("op")
                == "=="
            and isinstance(prefix, dict)
            and prefix.get("addr")
                == str(
                    expected_network
                    .network_address
                )
            and prefix.get("len")
                == expected_network
                .prefixlen
        ):
            return True

    return False


def nft_rule_has_ct_state_replyable(
    rule
):
    expected = {
        NFT_CT_STATE_ESTABLISHED,
        NFT_CT_STATE_RELATED,
    }

    for expression in nft_rule_expressions(
        rule
    ):
        match = expression.get(
            "match"
        )

        if not isinstance(match, dict):
            continue

        left = match.get(
            "left"
        )

        if not isinstance(left, dict):
            continue

        ct = left.get(
            "ct"
        )

        right = match.get(
            "right"
        )

        if (
            isinstance(ct, dict)
            and ct.get("key")
                == "state"
            and match.get("op")
                == "in"
            and isinstance(
                right,
                list,
            )
            and set(right) == expected
        ):
            return True

    return False


def nft_rule_has_ct_reply_direction(
    rule
):
    for expression in nft_rule_expressions(
        rule
    ):
        match = expression.get(
            "match"
        )

        if not isinstance(match, dict):
            continue

        left = match.get(
            "left"
        )

        if not isinstance(left, dict):
            continue

        ct = left.get(
            "ct"
        )

        if (
            isinstance(ct, dict)
            and ct.get("key")
                == "direction"
            and match.get("op")
                == "=="
            and match.get("right")
                == NFT_CT_DIRECTION_REPLY
        ):
            return True

    return False


def nft_rule_has_verdict(
    rule,
    verdict,
):
    for expression in nft_rule_expressions(
        rule
    ):
        if (
            isinstance(expression, dict)
            and verdict in expression
            and expression[
                verdict
            ] is None
        ):
            return True

    return False


def nft_rule_has_vmap(
    rule,
    map_name,
    field,
):
    expected_data = (
        f"@{map_name}"
    )

    for expression in nft_rule_expressions(
        rule
    ):
        vmap = expression.get(
            "vmap"
        )

        if not isinstance(vmap, dict):
            continue

        key = vmap.get(
            "key"
        )

        if not isinstance(key, dict):
            continue

        payload = key.get(
            "payload"
        )

        if (
            vmap.get("data")
                == expected_data
            and isinstance(
                payload,
                dict,
            )
            and payload.get("protocol")
                == "ip"
            and payload.get("field")
                == field
        ):
            return True

    return False


def validate_nft_chain_metadata(
    chain,
    *,
    name,
    hook,
):
    expected = {
        "family": NFT_FAMILY,
        "table": NFT_TABLE,
        "name": name,
        "type": "filter",
        "hook": hook,
        "prio": -10,
        "policy": "accept",
    }

    for key, value in expected.items():
        if chain.get(key) != value:
            raise ExecutorError(
                "NFT activation chain metadata validation failed"
            )


def validate_nft_forward_rules(
    rules
):
    """
    Validate the destination-keyed return-dispatch architecture.

    Ordered rules:
      0. established/related reply -> return_dispatch by daddr
      1. VPN-originated traffic -> forward_dispatch by saddr
      2. unknown VPN source -> DROP
      3. unknown VPN destination -> DROP
    """

    if len(rules) != 4:
        raise ExecutorError(
            "NFT forward activation rule count is invalid"
        )

    return_dispatch = rules[0]

    if not (
        nft_rule_has_meta_match(
            return_dispatch,
            "oifname",
            WG_INTERFACE,
        )
        and
        nft_rule_has_ipv4_prefix_match(
            return_dispatch,
            "daddr",
            str(VPN_CIDR),
        )
        and
        nft_rule_has_ct_state_replyable(
            return_dispatch
        )
        and
        nft_rule_has_ct_reply_direction(
            return_dispatch
        )
        and
        nft_rule_has_vmap(
            return_dispatch,
            NFT_RETURN_DISPATCH,
            "daddr",
        )
        and not nft_rule_has_verdict(
            return_dispatch,
            "accept",
        )
    ):
        raise ExecutorError(
            "NFT forward return dispatch rule validation failed"
        )

    source_dispatch = rules[1]

    if not (
        nft_rule_has_meta_match(
            source_dispatch,
            "iifname",
            WG_INTERFACE,
        )
        and
        nft_rule_has_ipv4_prefix_match(
            source_dispatch,
            "saddr",
            str(VPN_CIDR),
        )
        and
        nft_rule_has_vmap(
            source_dispatch,
            NFT_FORWARD_DISPATCH,
            "saddr",
        )
    ):
        raise ExecutorError(
            "NFT forward source dispatch rule validation failed"
        )

    source_fallback = rules[2]

    if not (
        nft_rule_has_meta_match(
            source_fallback,
            "iifname",
            WG_INTERFACE,
        )
        and
        nft_rule_has_ipv4_prefix_match(
            source_fallback,
            "saddr",
            str(VPN_CIDR),
        )
        and
        nft_rule_has_verdict(
            source_fallback,
            "drop",
        )
    ):
        raise ExecutorError(
            "NFT forward source fail-closed rule validation failed"
        )

    destination_fallback = rules[3]

    if not (
        nft_rule_has_meta_match(
            destination_fallback,
            "oifname",
            WG_INTERFACE,
        )
        and
        nft_rule_has_ipv4_prefix_match(
            destination_fallback,
            "daddr",
            str(VPN_CIDR),
        )
        and
        nft_rule_has_verdict(
            destination_fallback,
            "drop",
        )
    ):
        raise ExecutorError(
            "NFT forward destination fail-closed rule validation failed"
        )



def validate_nft_input_rules(
    rules
):
    if len(rules) != 2:
        raise ExecutorError(
            "NFT input activation rule count is invalid"
        )

    dispatch = rules[0]

    if not (
        nft_rule_has_meta_match(
            dispatch,
            "iifname",
            WG_INTERFACE,
        )
        and
        nft_rule_has_ipv4_prefix_match(
            dispatch,
            "saddr",
            str(VPN_CIDR),
        )
        and
        nft_rule_has_vmap(
            dispatch,
            NFT_INPUT_DISPATCH,
            "saddr",
        )
    ):
        raise ExecutorError(
            "NFT input dispatch rule validation failed"
        )

    fallback = rules[1]

    if not (
        nft_rule_has_meta_match(
            fallback,
            "iifname",
            WG_INTERFACE,
        )
        and
        nft_rule_has_ipv4_prefix_match(
            fallback,
            "saddr",
            str(VPN_CIDR),
        )
        and
        nft_rule_has_verdict(
            fallback,
            "drop",
        )
    ):
        raise ExecutorError(
            "NFT input fail-closed rule validation failed"
        )


def validate_nft_activation_framework():
    """
    Validate the live activation framework structurally using
    nftables JSON rather than its human-readable rendering.
    """

    if nft_activation_state() != "active":
        raise ExecutorError(
            "NFT activation framework is not active"
        )

    forward = (
        nft_json_chain_snapshot(
            NFT_FORWARD_CHAIN
        )
    )

    input_snapshot = (
        nft_json_chain_snapshot(
            NFT_INPUT_CHAIN
        )
    )

    validate_nft_chain_metadata(
        forward["chain"],
        name=NFT_FORWARD_CHAIN,
        hook="forward",
    )

    validate_nft_chain_metadata(
        input_snapshot["chain"],
        name=NFT_INPUT_CHAIN,
        hook="input",
    )

    validate_nft_forward_rules(
        forward["rules"]
    )

    validate_nft_input_rules(
        input_snapshot["rules"]
    )

    return {
        "status": "active",
        "forward_rule_count":
            len(
                forward["rules"]
            ),
        "input_rule_count":
            len(
                input_snapshot[
                    "rules"
                ]
            ),
    }



def build_nft_activation_script():
    """
    Build one atomic transaction which installs both
    ZeroHackVPN base chains.

    The verdict maps and peer chains must already exist.
    """

    forward_chain_definition = (
        f"add chain {NFT_FAMILY} "
        f"{NFT_TABLE} {NFT_FORWARD_CHAIN} "
        "{ "
        "type filter hook forward priority -10; "
        "policy accept; "
        "}"
    )

    input_chain_definition = (
        f"add chain {NFT_FAMILY} "
        f"{NFT_TABLE} {NFT_INPUT_CHAIN} "
        "{ "
        "type filter hook input priority -10; "
        "policy accept; "
        "}"
    )

    lines = [
        forward_chain_definition,

        # Replies returning to a currently authorized VPN peer
        # are resolved by destination VPN address.
        #
        # Removing a peer from return_dispatch therefore revokes
        # already-established reply traffic immediately.
        (
            f"add rule {NFT_FAMILY} "
            f"{NFT_TABLE} {NFT_FORWARD_CHAIN} "
            f'oifname "{WG_INTERFACE}" '
            f"ip daddr {VPN_CIDR} "
            "ct state established,related "
            "ct direction reply "
            f"ip daddr vmap "
            f"@{NFT_RETURN_DISPATCH}"
        ),

        # New/original VPN-originated forwarding enters
        # the exact peer-specific verdict map.
        (
            f"add rule {NFT_FAMILY} "
            f"{NFT_TABLE} {NFT_FORWARD_CHAIN} "
            f'iifname "{WG_INTERFACE}" '
            f"ip saddr {VPN_CIDR} "
            f"ip saddr vmap "
            f"@{NFT_FORWARD_DISPATCH}"
        ),

        # Unknown/unmapped VPN sources are fail closed.
        (
            f"add rule {NFT_FAMILY} "
            f"{NFT_TABLE} {NFT_FORWARD_CHAIN} "
            f'iifname "{WG_INTERFACE}" '
            f"ip saddr {VPN_CIDR} "
            "drop"
        ),

        # Unknown/unmapped destinations on the VPN interface
        # are also fail closed.
        (
            f"add rule {NFT_FAMILY} "
            f"{NFT_TABLE} {NFT_FORWARD_CHAIN} "
            f'oifname "{WG_INTERFACE}" '
            f"ip daddr {VPN_CIDR} "
            "drop"
        ),

        input_chain_definition,

        # Gateway access is resolved only through the
        # peer-specific INPUT verdict map.
        (
            f"add rule {NFT_FAMILY} "
            f"{NFT_TABLE} {NFT_INPUT_CHAIN} "
            f'iifname "{WG_INTERFACE}" '
            f"ip saddr {VPN_CIDR} "
            f"ip saddr vmap "
            f"@{NFT_INPUT_DISPATCH}"
        ),

        # Any VPN source not explicitly permitted to the
        # gateway is denied.
        (
            f"add rule {NFT_FAMILY} "
            f"{NFT_TABLE} {NFT_INPUT_CHAIN} "
            f'iifname "{WG_INTERFACE}" '
            f"ip saddr {VPN_CIDR} "
            "drop"
        ),
    ]

    return "\n".join(lines) + "\n"


def operation_activate_firewall_framework(
    request
):
    """
    Atomically activate the already staged nftables policy set.

    Exact staged-peer readiness is checked immediately before
    activation.
    """

    readiness = (
        validate_activation_readiness(
            request
        )
    )

    state = nft_activation_state()

    if state == "active":
        validate_nft_activation_framework()

        return {
            "status": "active",
            "already_active": True,
            "staged_peer_count":
                readiness[
                    "staged_peer_count"
                ],
            "staged_peer_digest":
                readiness[
                    "staged_peer_digest"
                ],
        }

    script = (
        build_nft_activation_script()
    )

    run_nft_script(
        script
    )

    validate_nft_activation_framework()

    return {
        "status": "active",
        "already_active": False,
        "staged_peer_count":
            readiness[
                "staged_peer_count"
            ],
        "staged_peer_digest":
            readiness[
                "staged_peer_digest"
            ],
    }


def operation_activation_readiness(request):
    return validate_activation_readiness(
        request
    )



def stage_nft_return_entry(
    address,
    return_chain,
):
    """
    Stage one return-dispatch jump to the peer-specific return chain.
    """

    stage_nft_dispatch_entry(
        address,
        NFT_RETURN_DISPATCH,
        return_chain,
    )




def operation_stage_firewall_policy(request):
    """
    Prepare a complete three-chain peer policy without activating
    enforcement.
    """

    policy = (
        normalize_firewall_policy_request(
            request
        )
    )

    address = policy["vpn_ip"]

    (
        forward_chain,
        input_chain,
        return_chain,
    ) = nft_peer_chain_names(
        address
    )

    ensure_nft_staging_framework()

    for chain in (
        forward_chain,
        input_chain,
        return_chain,
    ):
        ensure_nft_peer_chain(
            chain
        )

    (
        script,
        forward_rule_count,
        input_rule_count,
        return_rule_count,
    ) = build_nft_staged_policy_script(
        policy,
        forward_chain,
        input_chain,
        return_chain,
    )

    run_nft_script(
        script
    )

    stage_nft_dispatch_entry(
        address,
        NFT_FORWARD_DISPATCH,
        forward_chain,
    )

    stage_nft_dispatch_entry(
        address,
        NFT_INPUT_DISPATCH,
        input_chain,
    )

    stage_nft_return_entry(
        address,
        return_chain,
    )

    return {
        "status":
            "staged",

        "vpn_ip":
            str(address),

        "default_action":
            policy["default_action"],

        "forward_rule_count":
            forward_rule_count,

        "input_rule_count":
            input_rule_count,

        "return_rule_count":
            return_rule_count,
    }



def operation_health():
    public_key = run_command(
        [
            "wg",
            "show",
            WG_INTERFACE,
            "public-key",
        ]
    )

    listen_port = run_command(
        [
            "wg",
            "show",
            WG_INTERFACE,
            "listen-port",
        ]
    )

    address_output = run_command(
        [
            "ip",
            "-4",
            "-o",
            "addr",
            "show",
            "dev",
            WG_INTERFACE,
        ]
    )

    allowed_state = get_allowed_ip_state()

    return {
        "status": "ok",
        "interface": WG_INTERFACE,
        "vpn_cidr": str(VPN_CIDR),
        "server_ip": str(SERVER_IP),
        "server_public_key": public_key,
        "listen_port": int(listen_port),
        "interface_address": address_output,
        "peer_count": len(allowed_state),
    }


def operation_list_peers():
    """
    Return public keys of peers currently present
    on the live WireGuard interface.
    """

    result = run_command(
        [
            "wg",
            "show",
            WG_INTERFACE,
            "peers",
        ]
    )

    peers = [
        line.strip()
        for line in result.splitlines()
        if line.strip()
    ]

    return {
        "status": "ok",
        "peer_count": len(peers),
        "peers": peers,
    }




def operation_list_peer_runtime():
    """
    Return detailed runtime information
    for WireGuard peers.
    """

    result = run_command(
        [
            "wg",
            "show",
            WG_INTERFACE,
            "dump",
        ]
    )

    peers = []

    for line in result.splitlines():

        fields = line.split("\t")

        # wg dump interface line:
        # private_key public_key listen_port fwmark
        # skip it
        if len(fields) != 8:
            continue

        # Peer dump columns, in WireGuard's documented order.
        # Preshared keys and keepalive are not part of the RPC schema.
        (
            public_key,
            _preshared_key,
            endpoint,
            allowed_ips,
            latest_handshake,
            rx_bytes,
            tx_bytes,
            _persistent_keepalive,
        ) = fields

        if not public_key:
            continue

        def safe_int(value):
            try:
                return int(value)
            except Exception:
                return 0

        if endpoint == "(none)":
            endpoint = None

        if allowed_ips == "(none)":
            allowed_ips = []

        else:
            allowed_ips = allowed_ips.split(",")

        peers.append(
            {
                "public_key": public_key,
                "endpoint": endpoint,
                "allowed_ips": allowed_ips,
                "latest_handshake": safe_int(
                    latest_handshake
                ),
                "rx_bytes": safe_int(
                    rx_bytes
                ),
                "tx_bytes": safe_int(
                    tx_bytes
                ),
            }
        )

    return {
        "status": "ok",
        "peer_count": len(peers),
        "peers": peers,
    }


def operation_add_peer(request):
    public_key = validate_public_key(
        request.get("public_key")
    )

    address = validate_vpn_ip(
        request.get("vpn_ip")
    )

    requested_allowed_ip = (
        f"{address}/32"
    )

    current_state = get_allowed_ip_state()

    # --------------------------------------------------------
    # Protect against assigning the same VPN IP to another
    # WireGuard public key.
    # --------------------------------------------------------

    for existing_key, allowed_ips in current_state.items():

        if (
            requested_allowed_ip in allowed_ips
            and existing_key != public_key
        ):
            raise ExecutorError(
                f"{requested_allowed_ip} is already "
                "assigned to another WireGuard peer"
            )

    # --------------------------------------------------------
    # Idempotency:
    #
    # If the exact peer/IP already exists, return success
    # without changing wg0.
    # --------------------------------------------------------

    if public_key in current_state:

        existing_allowed = current_state[
            public_key
        ]

        if existing_allowed == [
            requested_allowed_ip
        ]:
            return {
                "status": "already_present",
                "public_key": public_key,
                "allowed_ip":
                    requested_allowed_ip,
            }

        raise ExecutorError(
            "WireGuard public key already exists "
            "with a different AllowedIPs value"
        )

    run_command(
        [
            "wg",
            "set",
            WG_INTERFACE,
            "peer",
            public_key,
            "allowed-ips",
            requested_allowed_ip,
        ]
    )

    # Verify kernel state after modification.

    updated_state = get_allowed_ip_state()

    if (
        public_key not in updated_state
        or requested_allowed_ip
        not in updated_state[public_key]
    ):
        raise ExecutorError(
            "WireGuard peer verification failed"
        )

    return {
        "status": "added",
        "public_key": public_key,
        "allowed_ip": requested_allowed_ip,
    }



def operation_replace_peer(request):
    old_public_key = validate_public_key(
        request.get("old_public_key")
    )

    new_public_key = validate_public_key(
        request.get("new_public_key")
    )

    if old_public_key == new_public_key:
        raise ExecutorError(
            "Old and new WireGuard public keys must differ"
        )

    address = validate_vpn_ip(
        request.get("vpn_ip")
    )

    requested_allowed_ip = (
        f"{address}/32"
    )

    current_state = get_allowed_ip_state()

    # --------------------------------------------------------
    # Protect against a third peer already owning the IP.
    # --------------------------------------------------------

    for existing_key, allowed_ips in current_state.items():

        if (
            requested_allowed_ip in allowed_ips
            and existing_key not in (
                old_public_key,
                new_public_key,
            )
        ):
            raise ExecutorError(
                f"{requested_allowed_ip} is already "
                "assigned to another WireGuard peer"
            )

    # --------------------------------------------------------
    # Idempotent retry path.
    #
    # If the new key already owns the requested IP and the
    # old key is absent, the replacement has already completed.
    # --------------------------------------------------------

    if new_public_key in current_state:

        new_allowed = current_state[
            new_public_key
        ]

        if new_allowed != [
            requested_allowed_ip
        ]:
            raise ExecutorError(
                "New WireGuard public key already exists "
                "with a different AllowedIPs value"
            )

        if old_public_key not in current_state:

            return {
                "status": "already_replaced",
                "old_public_key":
                    old_public_key,
                "new_public_key":
                    new_public_key,
                "allowed_ip":
                    requested_allowed_ip,
            }

        old_allowed = current_state[
            old_public_key
        ]

        # WireGuard may automatically move an AllowedIP from
        # the old key to the new key. In that situation the old
        # peer can remain with no useful AllowedIPs.
        old_is_empty = (
            old_allowed == []
            or old_allowed == ["(none)"]
        )

        old_is_expected = (
            old_allowed == [
                requested_allowed_ip
            ]
        )

        if not (
            old_is_empty
            or old_is_expected
        ):
            raise ExecutorError(
                "Old WireGuard peer has unexpected "
                "AllowedIPs; replacement refused"
            )

        run_command(
            [
                "wg",
                "set",
                WG_INTERFACE,
                "peer",
                old_public_key,
                "remove",
            ]
        )

        final_state = get_allowed_ip_state()

        if old_public_key in final_state:
            raise ExecutorError(
                "Old WireGuard peer removal "
                "verification failed"
            )

        if (
            new_public_key not in final_state
            or final_state[new_public_key]
            != [requested_allowed_ip]
        ):
            raise ExecutorError(
                "New WireGuard peer verification failed"
            )

        return {
            "status": "replaced",
            "old_public_key":
                old_public_key,
            "new_public_key":
                new_public_key,
            "allowed_ip":
                requested_allowed_ip,
        }

    # --------------------------------------------------------
    # Initial replacement requires the expected old peer.
    # --------------------------------------------------------

    if old_public_key not in current_state:
        raise ExecutorError(
            "Old WireGuard public key was not found"
        )

    old_allowed = current_state[
        old_public_key
    ]

    if old_allowed != [
        requested_allowed_ip
    ]:
        raise ExecutorError(
            "Old WireGuard peer AllowedIPs do not "
            "match the requested VPN IP"
        )

    new_peer_added = False

    try:

        # ----------------------------------------------------
        # Add the new key first.
        #
        # WireGuard may internally move the exact AllowedIP
        # from the old key to the new key.
        # ----------------------------------------------------

        run_command(
            [
                "wg",
                "set",
                WG_INTERFACE,
                "peer",
                new_public_key,
                "allowed-ips",
                requested_allowed_ip,
            ]
        )

        new_peer_added = True

        updated_state = get_allowed_ip_state()

        if (
            new_public_key not in updated_state
            or updated_state[new_public_key]
            != [requested_allowed_ip]
        ):
            raise ExecutorError(
                "New WireGuard peer was not "
                "applied correctly"
            )

        # ----------------------------------------------------
        # Remove the obsolete public key.
        # ----------------------------------------------------

        if old_public_key in updated_state:

            run_command(
                [
                    "wg",
                    "set",
                    WG_INTERFACE,
                    "peer",
                    old_public_key,
                    "remove",
                ]
            )

        final_state = get_allowed_ip_state()

        if old_public_key in final_state:
            raise ExecutorError(
                "Old WireGuard peer still exists "
                "after replacement"
            )

        if (
            new_public_key not in final_state
            or final_state[new_public_key]
            != [requested_allowed_ip]
        ):
            raise ExecutorError(
                "Replacement WireGuard peer "
                "verification failed"
            )

        return {
            "status": "replaced",
            "old_public_key":
                old_public_key,
            "new_public_key":
                new_public_key,
            "allowed_ip":
                requested_allowed_ip,
        }

    except Exception as original_error:

        # ----------------------------------------------------
        # Best-effort rollback.
        #
        # Restore the old key/IP first. Then remove the new
        # key. This keeps the previous client usable whenever
        # rollback succeeds.
        # ----------------------------------------------------

        if new_peer_added:

            try:

                run_command(
                    [
                        "wg",
                        "set",
                        WG_INTERFACE,
                        "peer",
                        old_public_key,
                        "allowed-ips",
                        requested_allowed_ip,
                    ]
                )

            except Exception:
                pass

            try:

                run_command(
                    [
                        "wg",
                        "set",
                        WG_INTERFACE,
                        "peer",
                        new_public_key,
                        "remove",
                    ]
                )

            except Exception:
                pass

        rollback_state = get_allowed_ip_state()

        rollback_ok = (
            old_public_key in rollback_state
            and rollback_state[old_public_key]
            == [requested_allowed_ip]
            and new_public_key not in rollback_state
        )

        if rollback_ok:
            raise ExecutorError(
                "WireGuard peer replacement failed; "
                "previous peer state was restored"
            ) from original_error

        raise ExecutorError(
            "WireGuard peer replacement failed and "
            "automatic rollback could not be verified"
        ) from original_error


def operation_remove_peer(request):
    public_key = validate_public_key(
        request.get("public_key")
    )

    current_state = get_allowed_ip_state()

    if public_key not in current_state:
        return {
            "status": "already_absent",
            "public_key": public_key,
        }

    expected_ip = request.get(
        "expected_vpn_ip"
    )

    if expected_ip is not None:

        address = validate_vpn_ip(
            expected_ip
        )

        expected_allowed = (
            f"{address}/32"
        )

        if (
            expected_allowed
            not in current_state[public_key]
        ):
            raise ExecutorError(
                "Peer exists but its AllowedIPs "
                "does not match expected_vpn_ip"
            )

    run_command(
        [
            "wg",
            "set",
            WG_INTERFACE,
            "peer",
            public_key,
            "remove",
        ]
    )

    updated_state = get_allowed_ip_state()

    if public_key in updated_state:
        raise ExecutorError(
            "WireGuard peer removal verification failed"
        )

    return {
        "status": "removed",
        "public_key": public_key,
    }


def handle_request(request):
    if not isinstance(request, dict):
        raise ExecutorError(
            "Request must be a JSON object"
        )

    operation = request.get("op")

    if operation == "health":
        return operation_health()

    if operation == "add_peer":
        return operation_add_peer(
            request
        )

    if operation == "replace_peer":
        return operation_replace_peer(
            request
        )

    if operation == "list_peers":
        return operation_list_peers()

    if operation == "list_peer_runtime":
        return operation_list_peer_runtime()

    if operation == "remove_peer":
        return operation_remove_peer(
            request
        )

    if operation == "activate_firewall_framework":
        return operation_activate_firewall_framework(
            request
        )

    if operation == "firewall_activation_readiness":
        return operation_activation_readiness(
            request
        )

    if operation == "stage_firewall_policy":
        return operation_stage_firewall_policy(
            request
        )

    if operation == "reset_firewall_staging":
        return operation_reset_firewall_staging(
            request
        )

    if operation == "install_firewall_bootstrap":
        return operation_install_firewall_bootstrap(
            request
        )

    if operation == "firewall_bootstrap_state":
        return operation_firewall_bootstrap_state(
            request
        )

    if operation == "release_firewall_bootstrap":
        return operation_release_firewall_bootstrap(
            request
        )

    if operation == "apply_firewall_policy":
        return operation_apply_firewall_policy(
            request
        )

    if operation == "remove_firewall_policy":
        return operation_remove_firewall_policy(
            request
        )

    raise ExecutorError(
        "Unsupported executor operation"
    )



class RPCProtocolError(RuntimeError):
    """A bounded frame was incomplete, malformed or over its limit."""


def rpc_set_timeout(connection, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RPCProtocolError("RPC deadline exceeded")
    connection.settimeout(remaining)


def rpc_encode_message(payload, limit):
    try:
        data = (json.dumps(payload, separators=(",", ":"), allow_nan=False)
                + "\n").encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise RPCProtocolError("Invalid RPC JSON") from exc
    if len(data) > limit:
        raise RPCProtocolError("RPC message exceeds maximum size")
    return data


def rpc_unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RPCProtocolError("Duplicate RPC JSON key")
        result[key] = value
    return result


def rpc_invalid_constant(value):
    raise RPCProtocolError("Invalid RPC JSON constant")


def rpc_receive_message(connection, limit, deadline, require_eof=True):
    data = bytearray()
    terminated = False
    while True:
        rpc_set_timeout(connection, deadline)
        chunk = connection.recv(min(4096, limit + 1 - len(data)))
        if not chunk:
            if not terminated:
                raise RPCProtocolError("Incomplete RPC frame")
            break
        data.extend(chunk)
        # Check size before checking the terminator, including the final chunk.
        if len(data) > limit:
            raise RPCProtocolError("RPC message exceeds maximum size")
        newline = data.find(b"\n")
        if newline >= 0:
            if newline != len(data) - 1:
                raise RPCProtocolError("Trailing RPC frame data")
            terminated = True
            if not require_eof:
                break
    try:
        result = json.loads(bytes(data[:-1]).decode("utf-8"),
                            object_pairs_hook=rpc_unique_object,
                            parse_constant=rpc_invalid_constant)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise RPCProtocolError("Invalid RPC JSON") from exc
    if not isinstance(result, dict):
        raise RPCProtocolError("RPC message must be a JSON object")
    return result


def authorize_connection(connection):
    """Authenticate numeric credentials as seen in the Executor user namespace."""
    option = getattr(socket, "SO_PEERCRED", None)
    if option is None:
        raise ExecutorError("Peer credentials unavailable")
    try:
        raw = connection.getsockopt(socket.SOL_SOCKET, option, struct.calcsize("iII"))
        if not isinstance(raw, bytes) or len(raw) != struct.calcsize("iII"):
            raise ValueError("Invalid credentials")
        _pid, uid, gid = struct.unpack("iII", raw)
    except (OSError, ValueError, struct.error) as exc:
        raise ExecutorError("Peer credentials unavailable") from exc
    # Do not use PID: peers in another PID namespace may be reported as PID 0.
    if uid != CONTROLLER_UID or gid != CONTROLLER_GID:
        raise ExecutorError("Unauthorized executor caller")


def send_response(connection, payload):
    try:
        encoded = rpc_encode_message(payload, MAX_RESPONSE_BYTES)
    except RPCProtocolError:
        encoded = rpc_encode_message({
            "ok": False, "request_id": payload.get("request_id"),
            "error": "Executor response exceeds maximum size or is invalid",
        }, MAX_RESPONSE_BYTES)
    connection.settimeout(RESPONSE_TIMEOUT_SECONDS)
    connection.sendall(encoded)


def process_connection(connection):
    global operation_deadline
    # Authenticate before parsing, reading payload bytes or invoking any operation.
    authorize_connection(connection)
    request = rpc_receive_message(
        connection, MAX_REQUEST_BYTES, time.monotonic() + REQUEST_TIMEOUT_SECONDS,
        require_eof=False,
    )
    request_id = request.get("request_id")
    if request_id is not None and (
        not isinstance(request_id, str) or len(request_id) > 128
    ):
        raise ExecutorError("Invalid request_id")
    operation_deadline = time.monotonic() + OPERATION_TIMEOUT_SECONDS
    try:
        try:
            result = handle_request(request)
            response = {"ok": True, "request_id": request_id, "result": result}
        except ExecutorError as exc:
            response = {"ok": False, "request_id": request_id, "error": str(exc)}
    finally:
        operation_deadline = None
    send_response(connection, response)


def shutdown_handler(
    signum,
    frame,
):
    global running
    global server_socket

    running = False

    if server_socket is not None:
        try:
            server_socket.close()
        except Exception:
            pass




def prepare_socket():
    if getattr(socket, "SO_PEERCRED", None) is None:
        raise ExecutorError("Linux peer credentials are required")
    # Owned-file chmod needs no CAP_CHOWN. Creation uses the primary GID.
    owner = os.geteuid()
    if owner != 0 or os.getegid() != SOCKET_GID:
        raise ExecutorError("Executor must run as UID 0 with primary socket GID")
    directory = os.path.dirname(SOCKET_PATH)
    os.makedirs(directory, mode=0o750, exist_ok=True)
    # Parent paths must be administrator-controlled. Never follow the socket dir.
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory_state = os.fstat(fd)
        if directory_state.st_uid != owner or directory_state.st_gid != SOCKET_GID:
            raise ExecutorError("Unexpected socket directory ownership")
        # Clear the previous setgid/group-write bits, including an existing 2770.
        os.fchmod(fd, 0o750)
        if os.path.lexists(SOCKET_PATH):
            existing = os.lstat(SOCKET_PATH)
            if not stat.S_ISSOCK(existing.st_mode) or existing.st_uid != owner:
                raise ExecutorError("Unsafe socket replacement target")
            os.unlink(SOCKET_PATH)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        mask = os.umask(0o077)
        try:
            sock.bind(SOCKET_PATH)
            created = os.lstat(SOCKET_PATH)
            if (
                not stat.S_ISSOCK(created.st_mode)
                or created.st_uid != owner
                or created.st_gid != SOCKET_GID
            ):
                raise ExecutorError("Unexpected socket ownership after bind")
            os.chmod(SOCKET_PATH, 0o660, follow_symlinks=False)
            sock.listen(8)
        except Exception:
            sock.close()
            raise
        finally:
            os.umask(mask)
        return sock
    finally:
        os.close(fd)


# ============================================================
# WireGuard namespace watchdog
# ============================================================

def _wireguard_interface_available():
    """
    Verify that wg0 is accessible from this executor's
    current network namespace.
    """

    import subprocess

    result = subprocess.run(
        [
            "wg",
            "show",
            "wg0",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=3,
    )

    return result.returncode == 0


def _wireguard_namespace_watchdog():
    """
    Detect a stale executor network namespace.

    When the wireguard container restarts, wg0 moves into its
    replacement network namespace. The existing executor cannot
    migrate namespaces while running, so terminating PID 1 lets
    Docker's restart policy reattach it to the current namespace.
    """

    import os
    import time

    startup_grace_seconds = 15
    check_interval_seconds = 5
    failure_threshold = 3

    time.sleep(
        startup_grace_seconds
    )

    consecutive_failures = 0

    while True:

        try:
            available = (
                _wireguard_interface_available()
            )

        except Exception:
            available = False


        if available:

            consecutive_failures = 0

        else:

            consecutive_failures += 1

            print(
                "WireGuard namespace watchdog: "
                f"wg0 unavailable "
                f"({consecutive_failures}/"
                f"{failure_threshold})",
                flush=True,
            )


        if (
            consecutive_failures
            >= failure_threshold
        ):

            print(
                "WireGuard namespace watchdog: "
                "stale namespace detected; "
                "terminating executor for Docker recovery",
                flush=True,
            )

            os._exit(
                75
            )


        time.sleep(
            check_interval_seconds
        )


def _start_wireguard_namespace_watchdog():
    import threading

    thread = threading.Thread(
        target=
            _wireguard_namespace_watchdog,
        name="wg0-namespace-watchdog",
        daemon=True,
    )

    thread.start()


def main():
    _start_wireguard_namespace_watchdog()

    global server_socket

    signal.signal(
        signal.SIGTERM,
        shutdown_handler,
    )

    signal.signal(
        signal.SIGINT,
        shutdown_handler,
    )

    server_socket = prepare_socket()

    print(
        "ZerohackVPN WireGuard executor started",
        flush=True,
    )

    print(
        f"Socket: {SOCKET_PATH}",
        flush=True,
    )

    print(
        f"Interface: {WG_INTERFACE}",
        flush=True,
    )

    while running:

        try:
            connection, _ = (
                server_socket.accept()
            )

        except OSError:

            if not running:
                break

            raise

        with connection:

            try:
                process_connection(
                    connection
                )

            except Exception as exc:

                try:
                    send_response(
                        connection,
                        {
                            "ok": False,
                            "request_id": None,
                            "error":
                                "Executor request failed",
                        },
                    )

                except Exception:
                    pass

                print(
                    f"Executor request error: "
                    f"{type(exc).__name__}",
                    file=sys.stderr,
                    flush=True,
                )

    if os.path.exists(
        SOCKET_PATH
    ):
        try:
            os.unlink(
                SOCKET_PATH
            )
        except Exception:
            pass


if __name__ == "__main__":
    main()
