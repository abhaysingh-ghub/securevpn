import job_recovery

import base64
import hashlib
import ipaddress
import json
import os
import signal
import socket
import subprocess
import sys
import time
import uuid

import psycopg

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
import single_user_policy


# ============================================================
# Configuration
# ============================================================

DB_HOST = os.getenv(
    "DB_HOST",
    "zvpn-postgres",
)

DB_PORT = int(
    os.getenv(
        "DB_PORT",
        "5432",
    )
)

DB_NAME = os.getenv(
    "DB_NAME",
    "zerohackvpn",
)

DB_USER = os.getenv(
    "DB_USER",
    "zvpn_controller",
)

DB_PASSWORD_FILE = os.getenv(
    "POSTGRES_PASSWORD_FILE",
    "/run/secrets/postgres_controller_password",
)

MASTER_KEY_FILE = os.getenv(
    "CONTROLLER_MASTER_KEY_FILE",
    "/run/secrets/controller_credential_master_key",
)

EXECUTOR_SOCKET = os.getenv(
    "EXECUTOR_SOCKET",
    "/run/zvpn-executor/executor.sock",
)

WORKER_ENABLED = (
    os.getenv(
        "WORKER_ENABLED",
        "false",
    ).lower()
    == "true"
)

POLL_INTERVAL_SECONDS = int(
    os.getenv(
        "POLL_INTERVAL_SECONDS",
        "5",
    )
)

RETRY_DELAY_SECONDS = int(
    os.getenv(
        "RETRY_DELAY_SECONDS",
        "30",
    )
)


RUNTIME_SYNC_INTERVAL_SECONDS = int(
    os.environ.get(
        "RUNTIME_SYNC_INTERVAL_SECONDS",
        "60",
    )
)

RECONCILE_INTERVAL_SECONDS = int(
    os.getenv(
        "RECONCILE_INTERVAL_SECONDS",
        "60",
    )
)

# Covers request read (5), operation (45), response write (5), plus margin.
EXECUTOR_TIMEOUT_SECONDS = 60
EXECUTOR_MAX_REQUEST_BYTES = 16384
EXECUTOR_MAX_RESPONSE_BYTES = 2 * 1024 * 1024

running = True


# ============================================================
# Logging
# ============================================================

def log(message):
    print(
        f"[zvpn-controller] {message}",
        flush=True,
    )


# ============================================================
# Secrets
# ============================================================

def read_secret(path):
    with open(
        path,
        "r",
        encoding="utf-8",
    ) as handle:

        value = handle.read().strip()

    if not value:
        raise RuntimeError(
            f"Secret file is empty: {path}"
        )

    return value


def load_master_key():
    encoded = read_secret(
        MASTER_KEY_FILE
    )

    try:
        key = base64.b64decode(
            encoded,
            validate=True,
        )

    except Exception as exc:
        raise RuntimeError(
            "Controller master key is not valid Base64"
        ) from exc

    if len(key) != 32:
        raise RuntimeError(
            "Controller master key must decode "
            "to exactly 32 bytes"
        )

    return key


# ============================================================
# PostgreSQL
# ============================================================

def db_connect():
    password = read_secret(
        DB_PASSWORD_FILE
    )

    return psycopg.connect(
        host=DB_HOST,
        port=DB_PORT,
        dbname=DB_NAME,
        user=DB_USER,
        password=password,
        connect_timeout=5,
        application_name="zvpn-controller",
        options="-c statement_timeout=5000 -c lock_timeout=2000",
        row_factory=dict_row,
    )


# ============================================================
# Settings
# ============================================================

REQUIRED_SETTINGS = {
    "vpn.interface_name",
    "vpn.public_endpoint",
    "vpn.server_public_key",
    "vpn.default_allowed_ips",
    "vpn.persistent_keepalive_seconds",
    "vpn.client_address_prefix",
    "vpn.server_ip",
    "vpn.cidr",
    "vpn.listen_port",
    "security.one_time_config_ttl_minutes",
}


def load_settings():
    with db_connect() as connection:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT
                    setting_key,
                    setting_value
                FROM zvpn.system_settings
                WHERE setting_key = ANY(%s)
                """,
                (
                    list(
                        REQUIRED_SETTINGS
                    ),
                ),
            )

            settings = {
                row["setting_key"]:
                    row["setting_value"]
                for row in cursor.fetchall()
            }

    missing = (
        REQUIRED_SETTINGS
        - set(settings.keys())
    )

    if missing:
        raise RuntimeError(
            "Missing system settings: "
            + ", ".join(
                sorted(missing)
            )
        )

    return settings


# ============================================================
# WireGuard executor client
# ============================================================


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


def executor_request(payload):
    if not isinstance(payload, dict):
        raise RPCProtocolError("RPC request must be a JSON object")
    request_id = payload.get("request_id")
    if request_id is not None and (
        not isinstance(request_id, str) or len(request_id) > 128
    ):
        raise RPCProtocolError("Invalid request_id")
    encoded = rpc_encode_message(payload, EXECUTOR_MAX_REQUEST_BYTES)
    deadline = time.monotonic() + EXECUTOR_TIMEOUT_SECONDS
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        rpc_set_timeout(sock, deadline)
        sock.connect(EXECUTOR_SOCKET)
        rpc_set_timeout(sock, deadline)
        sock.sendall(encoded)
        sock.shutdown(socket.SHUT_WR)
        # EOF after response terminator proves there is only one complete response.
        response = rpc_receive_message(sock, EXECUTOR_MAX_RESPONSE_BYTES, deadline)
    finally:
        sock.close()
    if type(response.get("ok")) is not bool:
        raise RPCProtocolError("Invalid executor response envelope")
    if response.get("request_id") != request_id:
        raise RPCProtocolError("Executor response request_id mismatch")
    if not response["ok"]:
        error = response.get("error")
        if not isinstance(error, str) or not error:
            raise RPCProtocolError("Invalid executor error response")
        raise RuntimeError("WireGuard executor error: " + error)
    if not isinstance(response.get("result"), dict):
        raise RPCProtocolError("Invalid executor result")
    return response["result"]


def verify_executor(settings):
    result = executor_request(
        {
            "op": "health",
            "request_id":
                f"controller-health-{uuid.uuid4()}",
        }
    )

    expected_interface = str(
        settings[
            "vpn.interface_name"
        ]
    )

    expected_server_ip = str(
        settings[
            "vpn.server_ip"
        ]
    )

    expected_public_key = str(
        settings[
            "vpn.server_public_key"
        ]
    )

    expected_port = int(
        settings[
            "vpn.listen_port"
        ]
        if "vpn.listen_port" in settings
        else 51825
    )

    if (
        result.get("interface")
        != expected_interface
    ):
        raise RuntimeError(
            "Executor WireGuard interface "
            "does not match database setting"
        )

    if (
        result.get("server_ip")
        != expected_server_ip
    ):
        raise RuntimeError(
            "Executor server IP does not "
            "match database setting"
        )

    if (
        result.get("server_public_key")
        != expected_public_key
    ):
        raise RuntimeError(
            "Executor/server public key does not "
            "match database setting"
        )

    if (
        int(
            result.get(
                "listen_port",
                0,
            )
        )
        != expected_port
    ):
        raise RuntimeError(
            "Executor listen port does not "
            "match database setting"
        )

    return result


# ============================================================
# WireGuard key generation
# ============================================================

def generate_wireguard_keypair():
    private_result = subprocess.run(
        [
            "wg",
            "genkey",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )

    private_key = (
        private_result.stdout.strip()
    )

    public_result = subprocess.run(
        [
            "wg",
            "pubkey",
        ],
        input=private_key + "\n",
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )

    public_key = (
        public_result.stdout.strip()
    )

    if (
        not private_key
        or not public_key
    ):
        raise RuntimeError(
            "WireGuard key generation failed"
        )

    return (
        private_key,
        public_key,
    )


# ============================================================
# Client configuration
# ============================================================

def build_client_config(
    private_key,
    vpn_ip,
    settings,
    *,
    client_allowed_ips=None,
    config_endpoint=None,
):
    prefix = int(
        settings[
            "vpn.client_address_prefix"
        ]
    )

    endpoint = config_endpoint or str(
        settings[
            "vpn.public_endpoint"
        ]
    )

    server_public_key = str(
        settings[
            "vpn.server_public_key"
        ]
    )

    if client_allowed_ips is None:
        # Preserve the existing global-setting behavior exactly.
        allowed_ips = settings["vpn.default_allowed_ips"]
        if not isinstance(allowed_ips, list):
            raise RuntimeError(
                "vpn.default_allowed_ips must be a JSON array"
            )
    else:
        # Explicit overrides are IPv4 routes, not firewall permissions.
        if not isinstance(client_allowed_ips, list) or not client_allowed_ips:
            raise RuntimeError("client_allowed_ips must be a non-empty JSON array")
        allowed_ips = []
        for value in client_allowed_ips:
            if not isinstance(value, str) or not value.strip():
                raise RuntimeError("Invalid client IPv4 route")
            try:
                network = ipaddress.ip_network(value.strip(), strict=False)
            except ValueError as exc:
                raise RuntimeError("Invalid client IPv4 route") from exc
            if network.version != 4:
                raise RuntimeError("Only IPv4 client route overrides are supported")
            route = str(network)
            if route not in allowed_ips:
                allowed_ips.append(route)

    allowed_ips_text = ", ".join(
        str(item)
        for item in allowed_ips
    )

    keepalive = int(
        settings[
            "vpn.persistent_keepalive_seconds"
        ]
    )

    lines = [
        "[Interface]",
        f"PrivateKey = {private_key}",
        f"Address = {vpn_ip}/{prefix}",
        "MTU = 1280",
        "",
        "[Peer]",
        f"PublicKey = {server_public_key}",
        f"Endpoint = {endpoint}",
        f"AllowedIPs = {allowed_ips_text}",
    ]

    if keepalive > 0:
        lines.append(
            f"PersistentKeepalive = {keepalive}"
        )

    lines.append("")

    return "\n".join(
        lines
    )


# ============================================================
# Credential encryption
# ============================================================

def credential_aad(
    peer_id,
    credential_version,
):
    return (
        "zerohackvpn|"
        f"peer={peer_id}|"
        f"version={credential_version}"
    ).encode("utf-8")


def encrypt_client_config(
    master_key,
    peer_id,
    credential_version,
    client_config,
):
    nonce = os.urandom(12)

    aad = credential_aad(
        peer_id,
        credential_version,
    )

    encrypted = AESGCM(
        master_key
    ).encrypt(
        nonce,
        client_config.encode(
            "utf-8"
        ),
        aad,
    )

    return (
        nonce,
        encrypted,
    )


# ============================================================
# Controller job claiming
# ============================================================

def claim_job():
    return job_recovery.Store(sys.modules[__name__]).claim()


# ============================================================
# Prepare desired peer state
# ============================================================

def prepare_peer(
    job,
    settings,
    master_key,
):
    with db_connect() as connection:

        with connection.transaction():

            with connection.cursor() as cursor:
                job_recovery.guard(sys.modules[__name__], cursor, job)
                single_policy = single_user_policy.from_job(job, MAX_NETWORK_POLICY_RULES)

                cursor.execute(
                    """
                    SELECT
                        r.id
                            AS import_row_id,
                        r.import_id,
                        r.username,
                        host(r.ip_address)
                            AS requested_ip,
                        r.vpn_user_id,
                        r.vpn_peer_id,
                        r.ip_allocation_id,
                        r.provisioning_status,

                        u.status
                            AS user_status,
                        u.config_endpoint,

                        a.peer_id
                            AS allocation_peer_id,
                        a.status
                            AS allocation_status,
                        a.allocation_type

                    FROM
                        zvpn.bulk_user_import_rows r

                    JOIN
                        zvpn.vpn_users u
                    ON
                        u.id = r.vpn_user_id

                    JOIN
                        zvpn.vpn_ip_allocations a
                    ON
                        a.id = r.ip_allocation_id

                    WHERE
                        r.controller_job_id = %s

                    FOR UPDATE OF r, u, a
                    """,
                    (
                        job["id"],
                    ),
                )

                row = cursor.fetchone()

                if not row:
                    raise RuntimeError(
                        "Controller job has no "
                        "bulk import row"
                    )

                if (
                    str(
                        row["vpn_user_id"]
                    )
                    != str(
                        job["resource_id"]
                    )
                ):
                    raise RuntimeError(
                        "Controller job resource "
                        "does not match VPN user"
                    )

                if (
                    row[
                        "allocation_status"
                    ]
                    != "active"
                ):
                    raise RuntimeError(
                        "VPN IP allocation is not active"
                    )

                requested_ip = (
                    row["requested_ip"]
                )

                ipaddress.ip_address(
                    requested_ip
                )

                # ------------------------------------------------
                # Retry path:
                # Peer already prepared in PostgreSQL.
                # ------------------------------------------------

                if row["vpn_peer_id"]:

                    # Verify the policy persisted during the original preparation.
                    single_user_policy.persist(cursor, job, row["vpn_peer_id"], single_policy, retry=True)

                    cursor.execute(
                        """
                        SELECT
                            id,
                            public_key,
                            credential_version,
                            desired_state
                        FROM zvpn.vpn_peers
                        WHERE id = %s
                        AND deleted_at IS NULL
                        """,
                        (
                            row[
                                "vpn_peer_id"
                            ],
                        ),
                    )

                    peer = cursor.fetchone()

                    if not peer:
                        raise RuntimeError(
                            "Prepared VPN peer "
                            "record was not found"
                        )

                    if (
                        row[
                            "allocation_peer_id"
                        ]
                        is None
                    ):
                        cursor.execute(
                            """
                            UPDATE
                                zvpn.vpn_ip_allocations
                            SET
                                peer_id = %s
                            WHERE
                                id = %s
                            """,
                            (
                                peer["id"],
                                row[
                                    "ip_allocation_id"
                                ],
                            ),
                        )

                    elif (
                        str(
                            row[
                                "allocation_peer_id"
                            ]
                        )
                        != str(
                            peer["id"]
                        )
                    ):
                        raise RuntimeError(
                            "VPN IP allocation is "
                            "attached to another peer"
                        )

                    cursor.execute(
                        """
                        UPDATE
                            zvpn.bulk_user_import_rows
                        SET
                            provisioning_status =
                                'processing'
                        WHERE
                            id = %s
                        """,
                        (
                            row[
                                "import_row_id"
                            ],
                        ),
                    )

                    cursor.execute(
                        """
                        UPDATE
                            zvpn.bulk_user_imports
                        SET
                            status = 'processing'
                        WHERE
                            id = %s
                        AND status IN (
                            'queued',
                            'processing'
                        )
                        """,
                        (
                            row[
                                "import_id"
                            ],
                        ),
                    )

                    return {
                        "peer_id":
                            peer["id"],
                        "public_key":
                            peer[
                                "public_key"
                            ],
                        "credential_version":
                            peer[
                                "credential_version"
                            ],
                        "requested_ip":
                            requested_ip,
                        "vpn_user_id":
                            row[
                                "vpn_user_id"
                            ],
                        "import_id":
                            row[
                                "import_id"
                            ],
                        "import_row_id":
                            row[
                                "import_row_id"
                            ],
                        "ip_allocation_id":
                            row[
                                "ip_allocation_id"
                            ],
                    }

                # ------------------------------------------------
                # First preparation.
                # ------------------------------------------------

                (
                    client_private_key,
                    client_public_key,
                ) = generate_wireguard_keypair()

                credential_version = 1

                cursor.execute(
                    """
                    INSERT INTO zvpn.vpn_peers (
                        vpn_user_id,
                        peer_name,
                        public_key,
                        desired_state,
                        credential_version,
                        config_delivery_status
                    )
                    VALUES (
                        %s,
                        %s,
                        %s,
                        'enabled',
                        %s,
                        'available_once'
                    )
                    RETURNING id
                    """,
                    (
                        row["vpn_user_id"],
                        row["username"],
                        client_public_key,
                        credential_version,
                    ),
                )

                peer_id = (
                    cursor.fetchone()["id"]
                )

                single_user_policy.persist(cursor, job, peer_id, single_policy)

                client_config = (
                    build_client_config(
                        client_private_key,
                        requested_ip,
                        settings,
                        client_allowed_ips=(single_policy["client_allowed_ips"] if single_policy else None),
                        config_endpoint=row["config_endpoint"],
                    )
                )

                (
                    nonce,
                    encrypted_config,
                ) = encrypt_client_config(
                    master_key,
                    peer_id,
                    credential_version,
                    client_config,
                )

                ttl_minutes = int(
                    settings[
                        "security.one_time_config_ttl_minutes"
                    ]
                )

                cursor.execute(
                    """
                    INSERT INTO
                        zvpn.peer_one_time_credentials (
                            peer_id,
                            credential_version,
                            encryption_algorithm,
                            encrypted_config,
                            nonce,
                            expires_at
                        )
                    VALUES (
                        %s,
                        %s,
                        'AES-256-GCM',
                        %s,
                        %s,
                        now()
                            + (
                                %s
                                * interval '1 minute'
                            )
                    )
                    """,
                    (
                        peer_id,
                        credential_version,
                        encrypted_config,
                        nonce,
                        ttl_minutes,
                    ),
                )

                cursor.execute(
                    """
                    UPDATE
                        zvpn.vpn_ip_allocations
                    SET
                        peer_id = %s
                    WHERE
                        id = %s
                    AND
                        status = 'active'
                    AND
                        (
                            peer_id IS NULL
                            OR peer_id = %s
                        )
                    """,
                    (
                        peer_id,
                        row[
                            "ip_allocation_id"
                        ],
                        peer_id,
                    ),
                )

                if cursor.rowcount != 1:
                    raise RuntimeError(
                        "Unable to attach VPN IP "
                        "allocation to peer"
                    )

                desired_config = {
                    "interface":
                        settings[
                            "vpn.interface_name"
                        ],
                    "public_key":
                        client_public_key,
                    "allowed_ip":
                        f"{requested_ip}/32",
                    "client_allowed_ips":
                        (single_policy["client_allowed_ips"] if single_policy else settings["vpn.default_allowed_ips"]),
                    "public_endpoint": row["config_endpoint"] or settings["vpn.public_endpoint"],
                    "persistent_keepalive_seconds":
                        settings[
                            "vpn.persistent_keepalive_seconds"
                        ],
                }

                if single_policy is not None:
                    desired_config["client_routes_source"] = "single_user_policy"

                canonical_config = json.dumps(
                    desired_config,
                    sort_keys=True,
                    separators=(",", ":"),
                )

                config_hash = hashlib.sha256(
                    canonical_config.encode(
                        "utf-8"
                    )
                ).hexdigest()

                cursor.execute(
                    """
                    INSERT INTO
                        zvpn.config_revisions (
                            resource_type,
                            resource_id,
                            revision_number,
                            desired_config,
                            config_hash,
                            apply_status
                        )
                    VALUES (
                        'vpn_peer',
                        %s,
                        1,
                        %s,
                        %s,
                        'pending'
                    )
                    ON CONFLICT (
                        resource_type,
                        resource_id,
                        revision_number
                    )
                    DO NOTHING
                    """,
                    (
                        peer_id,
                        Jsonb(
                            desired_config
                        ),
                        config_hash,
                    ),
                )

                cursor.execute(
                    """
                    UPDATE
                        zvpn.bulk_user_import_rows
                    SET
                        vpn_peer_id = %s,
                        provisioning_status =
                            'processing'
                    WHERE
                        id = %s
                    """,
                    (
                        peer_id,
                        row[
                            "import_row_id"
                        ],
                    ),
                )

                cursor.execute(
                    """
                    UPDATE
                        zvpn.bulk_user_imports
                    SET
                        status = 'processing'
                    WHERE
                        id = %s
                    AND status IN (
                        'queued',
                        'processing'
                    )
                    """,
                    (
                        row[
                            "import_id"
                        ],
                    ),
                )

                # Do not log or return private key/config.

                return {
                    "peer_id":
                        peer_id,
                    "public_key":
                        client_public_key,
                    "credential_version":
                        credential_version,
                    "requested_ip":
                        requested_ip,
                    "vpn_user_id":
                        row[
                            "vpn_user_id"
                        ],
                    "import_id":
                        row[
                            "import_id"
                        ],
                    "import_row_id":
                        row[
                            "import_row_id"
                        ],
                    "ip_allocation_id":
                        row[
                            "ip_allocation_id"
                        ],
                }


# ============================================================
# Import state calculation
# ============================================================

def update_import_state(
    cursor,
    import_id,
):
    cursor.execute(
        """
        SELECT
            COUNT(*) AS total,

            COUNT(*) FILTER (
                WHERE provisioning_status =
                    'provisioned'
            ) AS provisioned,

            COUNT(*) FILTER (
                WHERE provisioning_status =
                    'failed'
            ) AS failed,

            COUNT(*) FILTER (
                WHERE provisioning_status IN (
                    'not_started',
                    'queued',
                    'processing'
                )
            ) AS remaining

        FROM
            zvpn.bulk_user_import_rows

        WHERE
            import_id = %s
        """,
        (
            import_id,
        ),
    )

    counts = cursor.fetchone()

    if counts["remaining"] > 0:

        status = "processing"
        completed = False

    elif (
        counts["failed"]
        == 0
    ):

        status = "completed"
        completed = True

    elif (
        counts["failed"]
        == counts["total"]
    ):

        status = "failed"
        completed = True

    else:

        status = "partial_failed"
        completed = True

    cursor.execute(
        """
        UPDATE
            zvpn.bulk_user_imports
        SET
            status = %s,
            completed_at =
                CASE
                    WHEN %s
                    THEN now()
                    ELSE completed_at
                END
        WHERE
            id = %s
        """,
        (
            status,
            completed,
            import_id,
        ),
    )


# ============================================================
# Successful provisioning
# ============================================================

def ensure_provisioned_peer_network_policy(cursor, job, prepared):
    """Apply and verify this peer's policy before any success metadata writes.

    The caller owns the controller lifecycle fence and DB transaction. A
    remote apply followed by DB failure is safely re-applied on recovery.
    """
    payload = job.get("payload") or {}
    if payload.get("request_source") == "single_user_api" and "single_user_policy" not in payload:
        raise RuntimeError("Single-user provisioning policy payload is missing")
    expected = single_user_policy.from_job(job, MAX_NETWORK_POLICY_RULES)
    if expected is not None:
        single_user_policy.persist(cursor, job, prepared["peer_id"], expected, retry=True)

    cursor.execute(
        """SELECT p.id AS peer_id, p.vpn_user_id, p.desired_state,
                  p.deleted_at, u.status AS user_status,
                  u.deleted_at AS user_deleted_at,
                  host(a.ip_address) AS vpn_ip
           FROM zvpn.vpn_peers p
           JOIN zvpn.vpn_users u ON u.id=p.vpn_user_id
           JOIN zvpn.vpn_ip_allocations a ON a.peer_id=p.id
           WHERE p.id=%s AND p.vpn_user_id=%s AND a.id=%s
             AND a.status='active'
           FOR UPDATE OF p,u,a""",
        (prepared["peer_id"], prepared["vpn_user_id"], prepared["ip_allocation_id"]),
    )
    peer = cursor.fetchone()
    if (peer is None or peer["deleted_at"] is not None
        or peer["user_deleted_at"] is not None
        or peer["desired_state"] != "enabled"
        or peer["user_status"] not in ("disabled", "active")):
        raise RuntimeError("Provisioning peer is no longer eligible for policy application")
    if str(ipaddress.IPv4Address(peer["vpn_ip"])) != str(ipaddress.IPv4Address(prepared["requested_ip"])):
        raise RuntimeError("Provisioning peer VPN address changed")

    cursor.execute(
        """SELECT id, policy_name, tunnel_mode, default_action
           FROM zvpn.access_policies WHERE peer_id=%s AND enabled=true
           ORDER BY id""", (prepared["peer_id"],),
    )
    policies = cursor.fetchall()
    desired = {"peer_id": prepared["peer_id"], "vpn_ip": peer["vpn_ip"],
               "default_action": "drop", "rules": []}
    policy_status = "configured" if len(policies) == 1 else "missing" if not policies else "ambiguous"
    if len(policies) == 1:
        policy = policies[0]
        if policy["default_action"] not in ("allow", "drop") or policy["tunnel_mode"] not in ("split", "full", "restricted_full"):
            raise RuntimeError("Invalid provisioned peer access policy")
        cursor.execute(
            """SELECT priority,destination_type,destination_value,protocol,
                      port_start,port_end,action
               FROM zvpn.policy_rules WHERE policy_id=%s AND enabled=true
               ORDER BY priority,id""", (policy["id"],),
        )
        rules = cursor.fetchall()
        if len(rules) > MAX_NETWORK_POLICY_RULES:
            raise RuntimeError("Too many provisioning network policy rules")
        desired["default_action"] = policy["default_action"]
        desired["rules"] = [normalize_controller_policy_rule(rule) for rule in rules]
    elif expected is not None:
        raise RuntimeError("Single-user access policy is missing or ambiguous")

    request = build_executor_firewall_policy_request(desired, "provision-policy-" + str(job["id"]))
    # The existing builder gives each attempt a fresh RPC request identifier.
    result = executor_request(request)
    if not isinstance(result, dict):
        raise RuntimeError("Invalid provisioning firewall executor response")
    if (result.get("status") != "applied"
        or result.get("vpn_ip") != desired["vpn_ip"]
        or result.get("default_action") != desired["default_action"]
        or any(result.get(field) != "match" for field in (
            "forward_map_state", "input_map_state", "return_map_state"))):
        raise RuntimeError("Provisioning firewall application was not verified")
    for field in ("forward_rule_count", "input_rule_count", "return_rule_count"):
        count = result.get(field)
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise RuntimeError("Invalid provisioning firewall rule count")

    job_recovery.guard(sys.modules[__name__], cursor, job, prepared)
    log("Provisioning firewall policy verified: peer=" + str(prepared["peer_id"])
        + " policy_status=" + policy_status)
    return result


def finalize_success(
    job,
    prepared,
):
    with db_connect() as connection:

        with connection.transaction():

            with connection.cursor() as cursor:
                job_recovery.guard(sys.modules[__name__], cursor, job, prepared)
                ensure_provisioned_peer_network_policy(cursor, job, prepared)

                cursor.execute(
                    """
                    UPDATE zvpn.vpn_users
                    SET
                        status = 'active'
                    WHERE id = %s
                    """,
                    (
                        prepared[
                            "vpn_user_id"
                        ],
                    ),
                )

                cursor.execute(
                    """
                    UPDATE
                        zvpn.vpn_ip_allocations
                    SET
                        peer_id = %s,
                        allocation_type =
                            'assigned'
                    WHERE
                        id = %s
                    AND
                        status = 'active'
                    """,
                    (
                        prepared[
                            "peer_id"
                        ],
                        prepared[
                            "ip_allocation_id"
                        ],
                    ),
                )

                cursor.execute(
                    """
                    UPDATE
                        zvpn.bulk_user_import_rows
                    SET
                        vpn_peer_id = %s,
                        provisioning_status =
                            'provisioned'
                    WHERE
                        id = %s
                    """,
                    (
                        prepared[
                            "peer_id"
                        ],
                        prepared[
                            "import_row_id"
                        ],
                    ),
                )

                cursor.execute(
                    """
                    UPDATE
                        zvpn.config_revisions
                    SET
                        apply_status = 'applied',
                        applied_at = now()
                    WHERE
                        resource_type =
                            'vpn_peer'
                    AND
                        resource_id = %s
                    AND
                        revision_number = 1
                    """,
                    (
                        prepared[
                            "peer_id"
                        ],
                    ),
                )

                cursor.execute(
                    """
                    UPDATE
                        zvpn.controller_jobs
                    SET
                        status = 'success',
                        finished_at = now(),
                        error_message = NULL
                    WHERE
                        id = %s
                    """,
                    (
                        job["id"],
                    ),
                )

                update_import_state(
                    cursor,
                    prepared[
                        "import_id"
                    ],
                )

                job_recovery.completed(sys.modules[__name__], cursor, job)


# ============================================================
# Failure / retry handling
# ============================================================


# ------------------------------------------------------------
# Phase 5.2E: legacy failure handler removed.
# Recovery/retry decisions are owned exclusively by
# job_recovery.run().
# ------------------------------------------------------------



# ============================================================
# Process one job
# ============================================================

def process_provision_job(job):
    return process_job(job)



# ============================================================
# Prepare WireGuard Credential Regeneration
# ============================================================

def prepare_regeneration(
    job,
    settings,
    master_key,
):

    with db_connect() as connection:

        with connection.transaction():

            with connection.cursor() as cursor:
                job_recovery.guard(sys.modules[__name__], cursor, job)

                cursor.execute(
                    """
                    SELECT
                        p.id AS peer_id,
                        p.vpn_user_id,
                        p.peer_name,
                        p.public_key,
                        p.desired_state,
                        p.credential_version,
                        p.config_delivery_status,

                        u.username,
                        u.status AS user_status,
                        u.config_endpoint,

                        a.id AS ip_allocation_id,
                        host(a.ip_address) AS vpn_ip,
                        a.status AS allocation_status,
                        a.allocation_type

                    FROM
                        zvpn.vpn_peers p

                    JOIN
                        zvpn.vpn_users u
                    ON
                        u.id = p.vpn_user_id

                    JOIN
                        zvpn.vpn_ip_allocations a
                    ON
                        a.peer_id = p.id
                    AND
                        a.status = 'active'

                    WHERE
                        p.id = %s

                    AND
                        p.deleted_at IS NULL

                    FOR UPDATE OF p, u, a
                    """,
                    (
                        job["resource_id"],
                    ),
                )

                peer = cursor.fetchone()

                if not peer:

                    raise RuntimeError(
                        "VPN peer for regeneration "
                        "was not found"
                    )

                if (
                    job["resource_type"]
                    != "vpn_peer"
                ):

                    raise RuntimeError(
                        "Regeneration job has invalid "
                        "resource_type"
                    )

                if (
                    peer["user_status"]
                    != "active"
                ):

                    raise RuntimeError(
                        "VPN user is not active"
                    )

                if (
                    peer["desired_state"]
                    != "enabled"
                ):

                    raise RuntimeError(
                        "VPN peer is not enabled"
                    )

                if (
                    peer["allocation_status"]
                    != "active"
                ):

                    raise RuntimeError(
                        "VPN IP allocation is not active"
                    )

                payload = dict(
                    job["payload"] or {}
                )

                expected_version = int(
                    payload.get(
                        "expected_credential_version",
                        peer[
                            "credential_version"
                        ],
                    )
                )

                staged_new_key = payload.get(
                    "new_public_key"
                )

                staged_old_key = payload.get(
                    "old_public_key"
                )

                staged_target_version = (
                    payload.get(
                        "target_credential_version"
                    )
                )

                staged_revision = payload.get(
                    "config_revision_number"
                )

                # ------------------------------------------------
                # Retry path.
                #
                # A previous attempt may already have created the
                # new encrypted credential and stored the new
                # public key in the job payload.
                # ------------------------------------------------

                if (
                    staged_new_key
                    and staged_old_key
                    and staged_target_version
                    and staged_revision
                ):

                    target_version = int(
                        staged_target_version
                    )

                    if (
                        target_version
                        != expected_version + 1
                    ):

                        raise RuntimeError(
                            "Staged credential version "
                            "is inconsistent"
                        )

                    if (
                        peer["credential_version"]
                        != expected_version
                    ):

                        raise RuntimeError(
                            "VPN peer credential version "
                            "changed while regeneration "
                            "was pending"
                        )

                    if (
                        peer["public_key"]
                        != staged_old_key
                    ):

                        raise RuntimeError(
                            "VPN peer public key changed "
                            "while regeneration was pending"
                        )

                    cursor.execute(
                        """
                        SELECT
                            id,
                            credential_version,
                            expires_at,
                            delivered_at,
                            revoked_at

                        FROM
                            zvpn.peer_one_time_credentials

                        WHERE
                            peer_id = %s

                        AND
                            credential_version = %s
                        """,
                        (
                            peer["peer_id"],
                            target_version,
                        ),
                    )

                    credential = (
                        cursor.fetchone()
                    )

                    if not credential:

                        raise RuntimeError(
                            "Staged regenerated credential "
                            "was not found"
                        )

                    if (
                        credential[
                            "delivered_at"
                        ]
                        is not None
                    ):

                        raise RuntimeError(
                            "Staged regenerated credential "
                            "was already delivered"
                        )

                    if (
                        credential[
                            "revoked_at"
                        ]
                        is not None
                    ):

                        raise RuntimeError(
                            "Staged regenerated credential "
                            "was revoked"
                        )

                    return {
                        "peer_id":
                            peer["peer_id"],

                        "vpn_user_id":
                            peer["vpn_user_id"],

                        "username":
                            peer["username"],

                        "vpn_ip":
                            peer["vpn_ip"],

                        "old_public_key":
                            staged_old_key,

                        "new_public_key":
                            staged_new_key,

                        "expected_version":
                            expected_version,

                        "target_version":
                            target_version,

                        "config_revision_number":
                            int(
                                staged_revision
                            ),
                    }

                # ------------------------------------------------
                # Initial regeneration preparation.
                # ------------------------------------------------

                if (
                    peer["credential_version"]
                    != expected_version
                ):

                    raise RuntimeError(
                        "VPN peer credential version "
                        "does not match regeneration request"
                    )

                selected_routes = single_user_policy.regeneration_routes(cursor, peer["peer_id"])

                old_public_key = (
                    peer["public_key"]
                )

                target_version = (
                    peer[
                        "credential_version"
                    ]
                    + 1
                )

                (
                    client_private_key,
                    client_public_key,
                ) = generate_wireguard_keypair()

                client_config = (
                    build_client_config(
                        client_private_key,
                        peer["vpn_ip"],
                        settings,
                        client_allowed_ips=selected_routes,
                        config_endpoint=peer["config_endpoint"],
                    )
                )

                (
                    nonce,
                    encrypted_config,
                ) = encrypt_client_config(
                    master_key,
                    peer["peer_id"],
                    target_version,
                    client_config,
                )

                ttl_minutes = int(
                    settings[
                        "security.one_time_config_ttl_minutes"
                    ]
                )

                cursor.execute(
                    """
                    INSERT INTO
                        zvpn.peer_one_time_credentials (
                            peer_id,
                            credential_version,
                            encryption_algorithm,
                            encrypted_config,
                            nonce,
                            expires_at
                        )

                    VALUES (
                        %s,
                        %s,
                        'AES-256-GCM',
                        %s,
                        %s,
                        now()
                            + (
                                %s
                                * interval '1 minute'
                            )
                    )
                    """,
                    (
                        peer["peer_id"],
                        target_version,
                        encrypted_config,
                        nonce,
                        ttl_minutes,
                    ),
                )

                # ------------------------------------------------
                # Create the next desired-state revision.
                # ------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        COALESCE(
                            MAX(revision_number),
                            0
                        ) + 1 AS next_revision

                    FROM
                        zvpn.config_revisions

                    WHERE
                        resource_type = 'vpn_peer'

                    AND
                        resource_id = %s
                    """,
                    (
                        peer["peer_id"],
                    ),
                )

                revision_number = (
                    cursor.fetchone()[
                        "next_revision"
                    ]
                )

                desired_config = {
                    "interface":
                        settings[
                            "vpn.interface_name"
                        ],

                    "public_key":
                        client_public_key,

                    "allowed_ip":
                        f"{peer['vpn_ip']}/32",

                    "client_allowed_ips":
                        (selected_routes if selected_routes is not None else settings["vpn.default_allowed_ips"]),

                    "public_endpoint": peer["config_endpoint"] or settings["vpn.public_endpoint"],

                    "persistent_keepalive_seconds":
                        settings[
                            "vpn.persistent_keepalive_seconds"
                        ],

                    "credential_version":
                        target_version,
                }

                if selected_routes is not None:
                    desired_config["client_routes_source"] = "single_user_policy"

                canonical_config = json.dumps(
                    desired_config,
                    sort_keys=True,
                    separators=(",", ":"),
                )

                config_hash = hashlib.sha256(
                    canonical_config.encode(
                        "utf-8"
                    )
                ).hexdigest()

                cursor.execute(
                    """
                    INSERT INTO
                        zvpn.config_revisions (
                            resource_type,
                            resource_id,
                            revision_number,
                            desired_config,
                            config_hash,
                            apply_status
                        )

                    VALUES (
                        'vpn_peer',
                        %s,
                        %s,
                        %s,
                        %s,
                        'pending'
                    )
                    """,
                    (
                        peer["peer_id"],
                        revision_number,
                        Jsonb(
                            desired_config
                        ),
                        config_hash,
                    ),
                )

                # ------------------------------------------------
                # Persist public staging information only.
                #
                # NEVER put the client private key or plaintext
                # configuration into controller_jobs.
                # ------------------------------------------------

                payload[
                    "expected_credential_version"
                ] = expected_version

                payload[
                    "target_credential_version"
                ] = target_version

                payload[
                    "old_public_key"
                ] = old_public_key

                payload[
                    "new_public_key"
                ] = client_public_key

                payload[
                    "vpn_ip"
                ] = peer["vpn_ip"]

                payload[
                    "config_revision_number"
                ] = revision_number

                cursor.execute(
                    """
                    UPDATE
                        zvpn.controller_jobs

                    SET
                        payload = %s

                    WHERE
                        id = %s
                    """,
                    (
                        Jsonb(payload),
                        job["id"],
                    ),
                )

                return {
                    "peer_id":
                        peer["peer_id"],

                    "vpn_user_id":
                        peer["vpn_user_id"],

                    "username":
                        peer["username"],

                    "vpn_ip":
                        peer["vpn_ip"],

                    "old_public_key":
                        old_public_key,

                    "new_public_key":
                        client_public_key,

                    "expected_version":
                        expected_version,

                    "target_version":
                        target_version,

                    "config_revision_number":
                        revision_number,
                }


# ============================================================
# Finalize Successful Credential Regeneration
# ============================================================

def finalize_regeneration(
    job,
    prepared,
):

    with db_connect() as connection:

        with connection.transaction():

            with connection.cursor() as cursor:
                job_recovery.guard(sys.modules[__name__], cursor, job, prepared)

                cursor.execute(
                    """
                    SELECT
                        public_key,
                        credential_version

                    FROM
                        zvpn.vpn_peers

                    WHERE
                        id = %s

                    FOR UPDATE
                    """,
                    (
                        prepared[
                            "peer_id"
                        ],
                    ),
                )

                peer = cursor.fetchone()

                if not peer:

                    raise RuntimeError(
                        "VPN peer disappeared during "
                        "regeneration"
                    )

                if (
                    peer[
                        "credential_version"
                    ]
                    != prepared[
                        "expected_version"
                    ]
                ):

                    raise RuntimeError(
                        "VPN peer credential version "
                        "changed before finalization"
                    )

                if (
                    peer["public_key"]
                    != prepared[
                        "old_public_key"
                    ]
                ):

                    raise RuntimeError(
                        "VPN peer public key changed "
                        "before finalization"
                    )

                cursor.execute(
                    """
                    UPDATE
                        zvpn.vpn_peers

                    SET
                        public_key = %s,
                        credential_version = %s,
                        config_delivery_status =
                            'available_once'

                    WHERE
                        id = %s
                    """,
                    (
                        prepared[
                            "new_public_key"
                        ],
                        prepared[
                            "target_version"
                        ],
                        prepared[
                            "peer_id"
                        ],
                    ),
                )

                # ------------------------------------------------
                # Revoke all older credential versions.
                # ------------------------------------------------

                cursor.execute(
                    """
                    UPDATE
                        zvpn.peer_one_time_credentials

                    SET
                        revoked_at =
                            COALESCE(
                                revoked_at,
                                now()
                            )

                    WHERE
                        peer_id = %s

                    AND
                        credential_version < %s
                    """,
                    (
                        prepared[
                            "peer_id"
                        ],
                        prepared[
                            "target_version"
                        ],
                    ),
                )

                cursor.execute(
                    """
                    UPDATE
                        zvpn.config_revisions

                    SET
                        apply_status = 'applied',
                        applied_at = now()

                    WHERE
                        resource_type =
                            'vpn_peer'

                    AND
                        resource_id = %s

                    AND
                        revision_number = %s
                    """,
                    (
                        prepared[
                            "peer_id"
                        ],
                        prepared[
                            "config_revision_number"
                        ],
                    ),
                )

                cursor.execute(
                    """
                    UPDATE
                        zvpn.controller_jobs

                    SET
                        status = 'success',
                        finished_at = now(),
                        error_message = NULL

                    WHERE
                        id = %s
                    """,
                    (
                        job["id"],
                    ),
                )

                job_recovery.completed(sys.modules[__name__], cursor, job)


# ============================================================
# Regeneration Failure / Retry Handling
# ============================================================


# ------------------------------------------------------------
# Phase 5.2E: legacy failure handler removed.
# Recovery/retry decisions are owned exclusively by
# job_recovery.run().
# ------------------------------------------------------------



# ============================================================
# Process Credential Regeneration Job
# ============================================================

def process_regeneration_job(job):
    return process_job(job)



# ============================================================
# Bulk operation state refresh
# ============================================================

def refresh_bulk_operation_state(
    cursor,
    operation_id,
):

    cursor.execute(
        """
        SELECT
            bo.total_items,

            COUNT(boi.id)
                FILTER (
                    WHERE boi.status='pending'
                ) AS pending_items,

            COUNT(boi.id)
                FILTER (
                    WHERE boi.status='queued'
                ) AS queued_items,

            COUNT(boi.id)
                FILTER (
                    WHERE boi.status='processing'
                ) AS processing_items,

            COUNT(boi.id)
                FILTER (
                    WHERE boi.status='success'
                ) AS success_items,

            COUNT(boi.id)
                FILTER (
                    WHERE boi.status='failed'
                ) AS failed_items,

            COUNT(boi.id)
                FILTER (
                    WHERE boi.status='skipped'
                ) AS skipped_items,

            COUNT(boi.id)
                FILTER (
                    WHERE boi.status='cancelled'
                ) AS cancelled_items

        FROM zvpn.bulk_operations bo

        LEFT JOIN zvpn.bulk_operation_items boi
            ON boi.bulk_operation_id=bo.id

        WHERE bo.id=%s

        GROUP BY bo.id
        """,
        (
            operation_id,
        ),
    )

    state = cursor.fetchone()

    if not state:
        raise RuntimeError(
            "Bulk operation was not found"
        )

    active_items = (
        state["pending_items"]
        + state["queued_items"]
        + state["processing_items"]
    )

    successful_items = (
        state["success_items"]
        + state["skipped_items"]
    )

    failed_items = (
        state["failed_items"]
    )

    cancelled_items = (
        state["cancelled_items"]
    )

    if active_items > 0:

        operation_status = (
            "processing"
        )

        terminal = False

    elif failed_items > 0:

        if (
            successful_items > 0
            or cancelled_items > 0
        ):

            operation_status = (
                "partial_failed"
            )

        else:

            operation_status = (
                "failed"
            )

        terminal = True

    elif cancelled_items > 0:

        operation_status = (
            "cancelled"
        )

        terminal = True

    else:

        operation_status = (
            "completed"
        )

        terminal = True

    cursor.execute(
        """
        UPDATE zvpn.bulk_operations

        SET
            status=%s,

            started_at=
                COALESCE(
                    started_at,
                    now()
                ),

            completed_at=
                CASE
                    WHEN %s
                    THEN COALESCE(
                        completed_at,
                        now()
                    )
                    ELSE NULL
                END

        WHERE id=%s
        """,
        (
            operation_status,
            terminal,
            operation_id,
        ),
    )


# ============================================================
# Prepare VPN peer deprovision
# ============================================================

def prepare_deprovision_job(
    job,
):

    payload = (
        job.get("payload")
        or {}
    )

    operation_id = payload.get(
        "bulk_operation_id"
    )

    item_id = payload.get(
        "bulk_operation_item_id"
    )

    vpn_user_id = payload.get(
        "vpn_user_id"
    )

    ip_allocation_id = payload.get(
        "ip_allocation_id"
    )

    if not operation_id:
        raise RuntimeError(
            "Deprovision job is missing "
            "bulk_operation_id"
        )

    if not item_id:
        raise RuntimeError(
            "Deprovision job is missing "
            "bulk_operation_item_id"
        )

    if not vpn_user_id:
        raise RuntimeError(
            "Deprovision job is missing "
            "vpn_user_id"
        )

    with db_connect() as connection:

        with connection.transaction():

            with connection.cursor() as cursor:
                job_recovery.guard(sys.modules[__name__], cursor, job)

                # --------------------------------------------------
                # Lock the exact operation item.
                # --------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        id,
                        bulk_operation_id,
                        vpn_user_id,
                        vpn_peer_id,
                        controller_job_id,
                        username_snapshot,
                        status

                    FROM zvpn.bulk_operation_items

                    WHERE id = %s

                    FOR UPDATE
                    """,
                    (
                        item_id,
                    ),
                )

                item = cursor.fetchone()

                if not item:
                    raise RuntimeError(
                        "Bulk operation item "
                        "was not found"
                    )

                if (
                    str(
                        item[
                            "bulk_operation_id"
                        ]
                    )
                    != str(operation_id)
                ):
                    raise RuntimeError(
                        "Bulk operation item does "
                        "not belong to requested "
                        "operation"
                    )

                if (
                    item[
                        "controller_job_id"
                    ]
                    is not None
                    and str(
                        item[
                            "controller_job_id"
                        ]
                    )
                    != str(job["id"])
                ):
                    raise RuntimeError(
                        "Bulk operation item is "
                        "linked to another "
                        "controller job"
                    )

                # --------------------------------------------------
                # Cross-check operation item against job payload.
                # --------------------------------------------------

                if (
                    str(item["vpn_user_id"])
                    != str(vpn_user_id)
                ):
                    raise RuntimeError(
                        "Bulk operation item does not belong "
                        "to requested VPN user"
                    )


                # --------------------------------------------------
                # Mark processing before touching runtime.
                # --------------------------------------------------

                cursor.execute(
                    """
                    UPDATE zvpn.bulk_operation_items

                    SET
                        status = 'processing',

                        started_at =
                            COALESCE(
                                started_at,
                                now()
                            ),

                        completed_at = NULL,

                        error_message = NULL

                    WHERE id = %s
                    """,
                    (
                        item_id,
                    ),
                )

                cursor.execute(
                    """
                    UPDATE zvpn.bulk_operations

                    SET
                        status = 'processing',

                        started_at =
                            COALESCE(
                                started_at,
                                now()
                            ),

                        completed_at = NULL

                    WHERE id = %s
                    """,
                    (
                        operation_id,
                    ),
                )

                # --------------------------------------------------
                # Lock VPN user.
                # --------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        id,
                        username,
                        status,
                        deleted_at

                    FROM zvpn.vpn_users

                    WHERE id = %s

                    FOR UPDATE
                    """,
                    (
                        vpn_user_id,
                    ),
                )

                vpn_user = (
                    cursor.fetchone()
                )

                if not vpn_user:
                    raise RuntimeError(
                        "VPN user was not found"
                    )

                peer = None

                if item["vpn_peer_id"]:

                    cursor.execute(
                        """
                        SELECT
                            id,
                            vpn_user_id,
                            public_key,
                            desired_state,
                            config_delivery_status,
                            disabled_at,
                            deleted_at

                        FROM zvpn.vpn_peers

                        WHERE id = %s

                        FOR UPDATE
                        """,
                        (
                            item[
                                "vpn_peer_id"
                            ],
                        ),
                    )

                    peer = (
                        cursor.fetchone()
                    )

                # --------------------------------------------------
                # Validate peer ownership.
                # --------------------------------------------------

                if item["vpn_peer_id"]:

                    if not peer:
                        raise RuntimeError(
                            "VPN peer referenced by bulk "
                            "operation item was not found"
                        )

                    if (
                        str(peer["vpn_user_id"])
                        != str(vpn_user["id"])
                    ):
                        raise RuntimeError(
                            "VPN peer does not belong to "
                            "requested VPN user"
                        )


                allocation = None

                if ip_allocation_id:

                    cursor.execute(
                        """
                        SELECT
                            id,
                            peer_id,
                            host(ip_address)
                                AS vpn_ip,
                            allocation_type,
                            status,
                            released_at

                        FROM zvpn.vpn_ip_allocations

                        WHERE id = %s

                        FOR UPDATE
                        """,
                        (
                            ip_allocation_id,
                        ),
                    )

                    allocation = (
                        cursor.fetchone()
                    )

                # --------------------------------------------------
                # Validate IP allocation ownership.
                # --------------------------------------------------

                if ip_allocation_id:

                    if not allocation:
                        raise RuntimeError(
                            "VPN IP allocation referenced "
                            "by job was not found"
                        )

                    allocation_peer_id = (
                        allocation["peer_id"]
                    )

                    if peer:

                        if allocation_peer_id is None:
                            raise RuntimeError(
                                "VPN IP allocation is not "
                                "linked to target peer"
                            )

                        if (
                            str(allocation_peer_id)
                            != str(peer["id"])
                        ):
                            raise RuntimeError(
                                "VPN IP allocation belongs "
                                "to another peer"
                            )

                    elif allocation_peer_id is not None:

                        raise RuntimeError(
                            "VPN IP allocation references "
                            "a peer but operation item "
                            "does not"
                        )


                # --------------------------------------------------
                # Current delete workflow handles one peer per user.
                #
                # Refuse deletion when another non-deleted peer exists
                # so a live peer can never remain attached to a
                # deleted VPN user.
                # --------------------------------------------------

                if peer:

                    cursor.execute(
                        """
                        SELECT
                            COUNT(*) AS peer_count

                        FROM zvpn.vpn_peers

                        WHERE
                            vpn_user_id = %s

                        AND
                            id <> %s

                        AND
                            deleted_at IS NULL
                        """,
                        (
                            vpn_user["id"],
                            peer["id"],
                        ),
                    )

                else:

                    cursor.execute(
                        """
                        SELECT
                            COUNT(*) AS peer_count

                        FROM zvpn.vpn_peers

                        WHERE
                            vpn_user_id = %s

                        AND
                            deleted_at IS NULL
                        """,
                        (
                            vpn_user["id"],
                        ),
                    )


                remaining_peers = (
                    cursor.fetchone()["peer_count"]
                )

                if remaining_peers > 0:
                    raise RuntimeError(
                        "VPN user has additional "
                        "non-deleted peers; all peers "
                        "must be deprovisioned before "
                        "the user can be deleted"
                    )


                return {
                    "operation_id":
                        operation_id,

                    "item_id":
                        item_id,

                    "vpn_user_id":
                        vpn_user["id"],

                    "username":
                        vpn_user[
                            "username"
                        ],

                    "peer_id":
                        (
                            peer["id"]
                            if peer
                            else None
                        ),

                    "public_key":
                        (
                            peer[
                                "public_key"
                            ]
                            if peer
                            else None
                        ),

                    "vpn_ip":
                        (
                            allocation[
                                "vpn_ip"
                            ]
                            if allocation
                            else None
                        ),

                    "ip_allocation_id":
                        (
                            allocation["id"]
                            if allocation
                            else None
                        ),
                }


# ============================================================
# Finalize successful deprovision
# ============================================================

def ensure_deprovisioned_peer_policy_removed(cursor, job, prepared):
    """Use the existing verified executor cleanup before releasing the address."""
    if not prepared.get("vpn_ip"):
        return
    job_recovery.guard(sys.modules[__name__], cursor, job, prepared)
    live = job_recovery.live_snapshot(executor_request({
        "op": "list_peer_runtime", "request_id": str(job["id"]) + "-cleanup-check"}))
    address = ipaddress.ip_network(str(prepared["vpn_ip"]) + "/32")
    if prepared.get("public_key") in live or any(address in networks for networks in live.values()):
        raise RuntimeError("Runtime peer/address remains; refusing firewall cleanup")
    result = executor_request({"op": "remove_firewall_policy", "vpn_ip": str(prepared["vpn_ip"]),
        "request_id": str(job["id"]) + "-policy-cleanup"})
    if (not isinstance(result, dict) or result.get("status") != "removed"
        or result.get("vpn_ip") != str(prepared["vpn_ip"])):
        raise RuntimeError("Deprovision firewall cleanup was not verified")
    job_recovery.guard(sys.modules[__name__], cursor, job, prepared)
    log("Deprovision firewall cleanup verified: peer=" + str(prepared.get("peer_id")))


def finalize_deprovision_success(
    job,
    prepared,
):

    with db_connect() as connection:

        with connection.transaction():

            with connection.cursor() as cursor:
                job_recovery.guard(sys.modules[__name__], cursor, job, prepared)
                ensure_deprovisioned_peer_policy_removed(cursor, job, prepared)

                # --------------------------------------------------
                # Lock controller job before final state commit.
                # --------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        id,
                        status

                    FROM zvpn.controller_jobs

                    WHERE id = %s

                    FOR UPDATE
                    """,
                    (
                        job["id"],
                    ),
                )

                job_row = (
                    cursor.fetchone()
                )

                if not job_row:
                    raise RuntimeError(
                        "Controller job not found "
                        "during deprovision "
                        "finalization"
                    )

                peer_id = (
                    prepared[
                        "peer_id"
                    ]
                )

                # --------------------------------------------------
                # Close active VPN session.
                #
                # Historical session rows and archive retention
                # are deliberately preserved.
                # --------------------------------------------------

                if peer_id:

                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_sessions

                        SET
                            session_state =
                                'closed',

                            disconnected_at =
                                COALESCE(
                                    disconnected_at,
                                    now()
                                )

                        WHERE
                            peer_id = %s

                        AND
                            session_state =
                                'active'
                        """,
                        (
                            peer_id,
                        ),
                    )


                    # ----------------------------------------------
                    # Destroy/revoke stored one-time credential.
                    #
                    # Ciphertext is overwritten before it is marked
                    # revoked. No client private-key material remains
                    # recoverable from this table.
                    # ----------------------------------------------

                    cursor.execute(
                        """
                        UPDATE
                            zvpn.peer_one_time_credentials

                        SET
                            encrypted_config =
                                decode(
                                    repeat(
                                        '00',
                                        octet_length(
                                            encrypted_config
                                        )
                                    ),
                                    'hex'
                                ),

                            nonce =
                                decode(
                                    repeat(
                                        '00',
                                        12
                                    ),
                                    'hex'
                                ),

                            revoked_at =
                                COALESCE(
                                    revoked_at,
                                    now()
                                )

                        WHERE
                            peer_id = %s
                        """,
                        (
                            peer_id,
                        ),
                    )


                    # ----------------------------------------------
                    # Mark desired peer deleted.
                    # ----------------------------------------------

                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_peers

                        SET
                            desired_state =
                                'deleted',

                            config_delivery_status =
                                'revoked',

                            disabled_at =
                                COALESCE(
                                    disabled_at,
                                    now()
                                ),

                            deleted_at =
                                COALESCE(
                                    deleted_at,
                                    now()
                                )

                        WHERE id = %s
                        """,
                        (
                            peer_id,
                        ),
                    )


                    # ----------------------------------------------
                    # Runtime truth after executor verification.
                    # ----------------------------------------------

                    cursor.execute(
                        """
                        INSERT INTO zvpn.peer_runtime_state (
                            peer_id,
                            actual_state,
                            sync_status,
                            endpoint_ip,
                            endpoint_port,
                            latest_handshake_at,
                            rx_bytes_total,
                            tx_bytes_total,
                            collected_at
                        )
                        VALUES (
                            %s,
                            'missing',
                            'in_sync',
                            NULL,
                            NULL,
                            NULL,
                            0,
                            0,
                            now()
                        )

                        ON CONFLICT (peer_id)
                        DO UPDATE SET
                            actual_state =
                                'missing',

                            sync_status =
                                'in_sync',

                            endpoint_ip =
                                NULL,

                            endpoint_port =
                                NULL,

                            collected_at =
                                now()
                        """,
                        (
                            peer_id,
                        ),
                    )


                # --------------------------------------------------
                # Release VPN IP allocation.
                #
                # The historical allocation row is retained.
                # --------------------------------------------------

                if prepared[
                    "ip_allocation_id"
                ]:

                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_ip_allocations

                        SET
                            status =
                                'released',

                            released_at =
                                COALESCE(
                                    released_at,
                                    now()
                                )

                        WHERE id = %s
                        """,
                        (
                            prepared[
                                "ip_allocation_id"
                            ],
                        ),
                    )


                # --------------------------------------------------
                # Lock VPN user during final lifecycle commit.
                #
                # This also prevents a concurrent peer creation from
                # racing with the final deletion state transition.
                # --------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        id

                    FROM zvpn.vpn_users

                    WHERE id = %s

                    FOR UPDATE
                    """,
                    (
                        prepared[
                            "vpn_user_id"
                        ],
                    ),
                )

                locked_user = (
                    cursor.fetchone()
                )

                if not locked_user:
                    raise RuntimeError(
                        "VPN user disappeared during "
                        "deprovision finalization"
                    )


                # --------------------------------------------------
                # Re-check that another non-deleted peer did not
                # appear between preparation and finalization.
                # --------------------------------------------------

                if peer_id:

                    cursor.execute(
                        """
                        SELECT
                            COUNT(*) AS peer_count

                        FROM zvpn.vpn_peers

                        WHERE
                            vpn_user_id = %s

                        AND
                            id <> %s

                        AND
                            deleted_at IS NULL
                        """,
                        (
                            prepared[
                                "vpn_user_id"
                            ],
                            peer_id,
                        ),
                    )

                else:

                    cursor.execute(
                        """
                        SELECT
                            COUNT(*) AS peer_count

                        FROM zvpn.vpn_peers

                        WHERE
                            vpn_user_id = %s

                        AND
                            deleted_at IS NULL
                        """,
                        (
                            prepared[
                                "vpn_user_id"
                            ],
                        ),
                    )


                remaining_peers = (
                    cursor.fetchone()["peer_count"]
                )

                if remaining_peers > 0:
                    raise RuntimeError(
                        "VPN user still has another "
                        "non-deleted peer during "
                        "finalization"
                    )


                # --------------------------------------------------
                # Soft-delete VPN user.
                # --------------------------------------------------

                cursor.execute(
                    """
                    UPDATE zvpn.vpn_users

                    SET
                        status =
                            'deleted',

                        deleted_at =
                            COALESCE(
                                deleted_at,
                                now()
                            )

                    WHERE id = %s
                    """,
                    (
                        prepared[
                            "vpn_user_id"
                        ],
                    ),
                )


                # --------------------------------------------------
                # Operation item success.
                # --------------------------------------------------

                cursor.execute(
                    """
                    UPDATE zvpn.bulk_operation_items

                    SET
                        status =
                            'success',

                        error_message =
                            NULL,

                        completed_at =
                            COALESCE(
                                completed_at,
                                now()
                            )

                    WHERE id = %s
                    """,
                    (
                        prepared[
                            "item_id"
                        ],
                    ),
                )


                # --------------------------------------------------
                # Controller job success.
                # --------------------------------------------------

                cursor.execute(
                    """
                    UPDATE zvpn.controller_jobs

                    SET
                        status =
                            'success',

                        finished_at =
                            now(),

                        error_message =
                            NULL

                    WHERE id = %s
                    """,
                    (
                        job["id"],
                    ),
                )


                # --------------------------------------------------
                # Recalculate master operation state.
                # --------------------------------------------------

                refresh_bulk_operation_state(
                    cursor,
                    prepared[
                        "operation_id"
                    ],
                )

                job_recovery.completed(sys.modules[__name__], cursor, job)


# ============================================================
# Deprovision failure / retry
# ============================================================


# ------------------------------------------------------------
# Phase 5.2E: legacy failure handler removed.
# Recovery/retry decisions are owned exclusively by
# job_recovery.run().
# ------------------------------------------------------------



# ============================================================
# Process peer deprovision job
# ============================================================

def process_deprovision_job(job):
    return process_job(job)



# ============================================================
# Selected-user peer state operations
# ============================================================

def prepare_selected_peer_state_job(
    job,
    action,
):

    if action not in (
        "disable",
        "enable",
    ):
        raise RuntimeError(
            "Unsupported selected peer state action"
        )

    expected_job_type = (
        f"vpn_peer.{action}"
    )

    if (
        job["job_type"]
        != expected_job_type
    ):
        raise RuntimeError(
            "Controller job type does not match "
            "selected peer state action"
        )

    payload = (
        job.get("payload")
        or {}
    )

    operation_id = payload.get(
        "bulk_operation_id"
    )

    item_id = payload.get(
        "bulk_operation_item_id"
    )

    vpn_user_id = payload.get(
        "vpn_user_id"
    )

    peer_id = payload.get(
        "vpn_peer_id"
    )

    ip_allocation_id = payload.get(
        "ip_allocation_id"
    )

    payload_vpn_ip = payload.get(
        "vpn_ip"
    )

    if not operation_id:
        raise RuntimeError(
            "Selected peer state job is missing "
            "bulk_operation_id"
        )

    if not item_id:
        raise RuntimeError(
            "Selected peer state job is missing "
            "bulk_operation_item_id"
        )

    if not vpn_user_id:
        raise RuntimeError(
            "Selected peer state job is missing "
            "vpn_user_id"
        )

    if not peer_id:
        raise RuntimeError(
            "Selected peer state job is missing "
            "vpn_peer_id"
        )

    if not ip_allocation_id:
        raise RuntimeError(
            "Selected peer state job is missing "
            "ip_allocation_id"
        )

    if not payload_vpn_ip:
        raise RuntimeError(
            "Selected peer state job is missing "
            "vpn_ip"
        )

    if (
        payload.get("source_type")
        != "selected_users"
    ):
        raise RuntimeError(
            "Selected peer state job has invalid "
            "source_type"
        )

    if (
        payload.get("operation_type")
        != action
    ):
        raise RuntimeError(
            "Selected peer state job operation_type "
            "does not match controller action"
        )


    with db_connect() as connection:

        with connection.transaction():

            with connection.cursor() as cursor:
                job_recovery.guard(sys.modules[__name__], cursor, job)

                # --------------------------------------------------
                # Lock operation and exact operation item.
                # --------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        boi.id,
                        boi.bulk_operation_id,
                        boi.vpn_user_id,
                        boi.vpn_peer_id,
                        boi.controller_job_id,
                        boi.username_snapshot,
                        boi.status AS item_status,

                        bo.operation_type,
                        bo.source_type,
                        bo.status AS operation_status

                    FROM zvpn.bulk_operation_items boi

                    JOIN zvpn.bulk_operations bo
                        ON bo.id=boi.bulk_operation_id

                    WHERE boi.id=%s

                    FOR UPDATE OF boi, bo
                    """,
                    (
                        item_id,
                    ),
                )

                item = cursor.fetchone()

                if not item:
                    raise RuntimeError(
                        "Selected bulk operation item "
                        "was not found"
                    )

                if (
                    str(
                        item[
                            "bulk_operation_id"
                        ]
                    )
                    != str(operation_id)
                ):
                    raise RuntimeError(
                        "Bulk operation item does not "
                        "belong to requested operation"
                    )

                if (
                    item["source_type"]
                    != "selected_users"
                ):
                    raise RuntimeError(
                        "Bulk operation source is not "
                        "selected_users"
                    )

                if (
                    item["operation_type"]
                    != action
                ):
                    raise RuntimeError(
                        "Bulk operation action does not "
                        "match controller action"
                    )

                if (
                    str(
                        item["controller_job_id"]
                    )
                    != str(job["id"])
                ):
                    raise RuntimeError(
                        "Bulk operation item is not "
                        "linked to this controller job"
                    )

                if (
                    str(item["vpn_user_id"])
                    != str(vpn_user_id)
                ):
                    raise RuntimeError(
                        "Bulk operation item VPN user "
                        "does not match payload"
                    )

                if (
                    str(item["vpn_peer_id"])
                    != str(peer_id)
                ):
                    raise RuntimeError(
                        "Bulk operation item VPN peer "
                        "does not match payload"
                    )


                # --------------------------------------------------
                # Lock user, peer and allocation.
                # --------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        u.id AS vpn_user_id,
                        u.username,
                        u.status AS user_status,
                        u.deleted_at AS user_deleted_at,

                        p.id AS peer_id,
                        p.vpn_user_id
                            AS peer_user_id,
                        p.public_key,
                        p.desired_state,
                        p.config_delivery_status,
                        p.disabled_at,
                        p.deleted_at
                            AS peer_deleted_at,

                        a.id AS ip_allocation_id,
                        a.peer_id
                            AS allocation_peer_id,
                        host(a.ip_address)
                            AS vpn_ip,
                        a.allocation_type,
                        a.status
                            AS allocation_status

                    FROM zvpn.vpn_users u

                    JOIN zvpn.vpn_peers p
                        ON p.vpn_user_id=u.id
                        AND p.id=%s

                    JOIN zvpn.vpn_ip_allocations a
                        ON a.id=%s

                    WHERE u.id=%s

                    FOR UPDATE OF u, p, a
                    """,
                    (
                        peer_id,
                        ip_allocation_id,
                        vpn_user_id,
                    ),
                )

                state = cursor.fetchone()

                if not state:
                    raise RuntimeError(
                        "Selected VPN user, peer or "
                        "allocation was not found"
                    )

                if (
                    state["user_deleted_at"]
                    is not None
                    or
                    state["user_status"]
                    == "deleted"
                ):
                    raise RuntimeError(
                        "Deleted VPN user cannot be "
                        f"{action}d"
                    )

                if (
                    state["peer_deleted_at"]
                    is not None
                ):
                    raise RuntimeError(
                        "Deleted VPN peer cannot be "
                        f"{action}d"
                    )

                if (
                    str(
                        state["peer_user_id"]
                    )
                    != str(vpn_user_id)
                ):
                    raise RuntimeError(
                        "VPN peer ownership mismatch"
                    )

                if (
                    str(
                        state[
                            "allocation_peer_id"
                        ]
                    )
                    != str(peer_id)
                ):
                    raise RuntimeError(
                        "VPN IP allocation ownership "
                        "mismatch"
                    )

                if (
                    state["allocation_status"]
                    != "active"
                ):
                    raise RuntimeError(
                        "VPN IP allocation is not active"
                    )

                if (
                    state["allocation_type"]
                    != "assigned"
                ):
                    raise RuntimeError(
                        "VPN IP allocation is not assigned"
                    )

                if (
                    str(state["vpn_ip"])
                    != str(payload_vpn_ip)
                ):
                    raise RuntimeError(
                        "VPN IP allocation does not "
                        "match controller payload"
                    )

                if (
                    state["desired_state"]
                    != action + "d"
                    and not (
                        action == "enable"
                        and
                        state["desired_state"]
                        == "enabled"
                    )
                ):
                    raise RuntimeError(
                        "VPN peer desired state does not "
                        "match requested operation"
                    )

                if (
                    action == "enable"
                    and
                    state[
                        "config_delivery_status"
                    ]
                    == "revoked"
                ):
                    raise RuntimeError(
                        "Revoked VPN peer cannot be enabled"
                    )


                # --------------------------------------------------
                # Current lifecycle model allows only one
                # non-deleted peer per selected user.
                # --------------------------------------------------

                cursor.execute(
                    """
                    SELECT COUNT(*) AS peer_count

                    FROM zvpn.vpn_peers

                    WHERE vpn_user_id=%s

                    AND deleted_at IS NULL
                    """,
                    (
                        vpn_user_id,
                    ),
                )

                peer_count = (
                    cursor.fetchone()[
                        "peer_count"
                    ]
                )

                if peer_count != 1:
                    raise RuntimeError(
                        "Selected VPN user does not have "
                        "exactly one non-deleted peer"
                    )


                # --------------------------------------------------
                # Mark operation item processing.
                # --------------------------------------------------

                cursor.execute(
                    """
                    UPDATE zvpn.bulk_operation_items

                    SET
                        status='processing',
                        started_at=
                            COALESCE(
                                started_at,
                                now()
                            ),
                        completed_at=NULL,
                        error_message=NULL

                    WHERE id=%s
                    """,
                    (
                        item_id,
                    ),
                )


                cursor.execute(
                    """
                    UPDATE zvpn.bulk_operations

                    SET
                        status='processing',
                        started_at=
                            COALESCE(
                                started_at,
                                now()
                            ),
                        completed_at=NULL

                    WHERE id=%s
                    """,
                    (
                        operation_id,
                    ),
                )


                return {
                    "operation_id":
                        operation_id,

                    "item_id":
                        item_id,

                    "vpn_user_id":
                        vpn_user_id,

                    "peer_id":
                        peer_id,

                    "ip_allocation_id":
                        ip_allocation_id,

                    "public_key":
                        state["public_key"],

                    "vpn_ip":
                        state["vpn_ip"],

                    "username":
                        state["username"],
                }


def finalize_selected_peer_state_success(
    job,
    prepared,
    action,
):

    with db_connect() as connection:

        with connection.transaction():

            with connection.cursor() as cursor:
                job_recovery.guard(sys.modules[__name__], cursor, job, prepared)
                if action == "enable":
                    ensure_provisioned_peer_network_policy(cursor, job,
                        dict(prepared, requested_ip=prepared["vpn_ip"]))

                cursor.execute(
                    """
                    SELECT
                        id,
                        status

                    FROM zvpn.controller_jobs

                    WHERE id=%s

                    FOR UPDATE
                    """,
                    (
                        job["id"],
                    ),
                )

                job_row = cursor.fetchone()

                if not job_row:
                    raise RuntimeError(
                        "Controller job was not found "
                        "during finalization"
                    )


                cursor.execute(
                    """
                    SELECT
                        u.id AS vpn_user_id,
                        u.status AS user_status,
                        u.deleted_at AS user_deleted_at,

                        p.id AS peer_id,
                        p.public_key,
                        p.desired_state,
                        p.deleted_at
                            AS peer_deleted_at,

                        a.id AS ip_allocation_id,
                        a.peer_id
                            AS allocation_peer_id,
                        host(a.ip_address)
                            AS vpn_ip,
                        a.status
                            AS allocation_status

                    FROM zvpn.vpn_users u

                    JOIN zvpn.vpn_peers p
                        ON p.vpn_user_id=u.id
                        AND p.id=%s

                    JOIN zvpn.vpn_ip_allocations a
                        ON a.id=%s

                    WHERE u.id=%s

                    FOR UPDATE OF u, p, a
                    """,
                    (
                        prepared["peer_id"],
                        prepared[
                            "ip_allocation_id"
                        ],
                        prepared[
                            "vpn_user_id"
                        ],
                    ),
                )

                state = cursor.fetchone()

                if not state:
                    raise RuntimeError(
                        "VPN lifecycle objects disappeared "
                        "during finalization"
                    )

                if (
                    state["user_deleted_at"]
                    is not None
                    or
                    state["peer_deleted_at"]
                    is not None
                ):
                    raise RuntimeError(
                        "VPN lifecycle object was deleted "
                        "during selected operation"
                    )

                if (
                    state["allocation_status"]
                    != "active"
                ):
                    raise RuntimeError(
                        "VPN IP allocation changed before "
                        "selected operation finalization"
                    )

                if (
                    str(
                        state[
                            "allocation_peer_id"
                        ]
                    )
                    != str(
                        prepared["peer_id"]
                    )
                ):
                    raise RuntimeError(
                        "VPN IP allocation ownership "
                        "changed during operation"
                    )

                if (
                    str(state["vpn_ip"])
                    != str(
                        prepared["vpn_ip"]
                    )
                ):
                    raise RuntimeError(
                        "VPN IP changed during selected "
                        "operation"
                    )


                if action == "disable":

                    # ----------------------------------------------
                    # Close active session only.
                    #
                    # Historical session/archive rows remain.
                    # ----------------------------------------------

                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_sessions

                        SET
                            session_state='closed',

                            disconnected_at=
                                COALESCE(
                                    disconnected_at,
                                    now()
                                )

                        WHERE peer_id=%s

                        AND session_state='active'
                        """,
                        (
                            prepared["peer_id"],
                        ),
                    )


                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_users

                        SET status='disabled'

                        WHERE id=%s

                        AND deleted_at IS NULL
                        """,
                        (
                            prepared[
                                "vpn_user_id"
                            ],
                        ),
                    )


                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_peers

                        SET
                            desired_state='disabled',

                            disabled_at=
                                COALESCE(
                                    disabled_at,
                                    now()
                                )

                        WHERE id=%s

                        AND deleted_at IS NULL
                        """,
                        (
                            prepared["peer_id"],
                        ),
                    )


                    cursor.execute(
                        """
                        INSERT INTO
                            zvpn.peer_runtime_state (
                                peer_id,
                                actual_state,
                                sync_status,
                                endpoint_ip,
                                endpoint_port,
                                collected_at
                            )
                        VALUES (
                            %s,
                            'disabled',
                            'in_sync',
                            NULL,
                            NULL,
                            now()
                        )

                        ON CONFLICT (peer_id)
                        DO UPDATE SET
                            actual_state='disabled',
                            sync_status='in_sync',
                            endpoint_ip=NULL,
                            endpoint_port=NULL,
                            collected_at=now()
                        """,
                        (
                            prepared["peer_id"],
                        ),
                    )


                elif action == "enable":

                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_peers

                        SET
                            desired_state='enabled',
                            disabled_at=NULL

                        WHERE id=%s

                        AND deleted_at IS NULL
                        """,
                        (
                            prepared["peer_id"],
                        ),
                    )


                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_users

                        SET status='active'

                        WHERE id=%s

                        AND deleted_at IS NULL
                        """,
                        (
                            prepared[
                                "vpn_user_id"
                            ],
                        ),
                    )


                    cursor.execute(
                        """
                        INSERT INTO
                            zvpn.peer_runtime_state (
                                peer_id,
                                actual_state,
                                sync_status,
                                endpoint_ip,
                                endpoint_port,
                                collected_at
                            )
                        VALUES (
                            %s,
                            'present',
                            'in_sync',
                            NULL,
                            NULL,
                            now()
                        )

                        ON CONFLICT (peer_id)
                        DO UPDATE SET
                            actual_state='present',
                            sync_status='in_sync',
                            endpoint_ip=NULL,
                            endpoint_port=NULL,
                            collected_at=now()
                        """,
                        (
                            prepared["peer_id"],
                        ),
                    )

                else:
                    raise RuntimeError(
                        "Unsupported selected peer "
                        "finalization action"
                    )


                # --------------------------------------------------
                # Operation item success.
                # --------------------------------------------------

                cursor.execute(
                    """
                    UPDATE zvpn.bulk_operation_items

                    SET
                        status='success',
                        error_message=NULL,
                        completed_at=
                            COALESCE(
                                completed_at,
                                now()
                            )

                    WHERE id=%s

                    AND controller_job_id=%s
                    """,
                    (
                        prepared["item_id"],
                        job["id"],
                    ),
                )


                # --------------------------------------------------
                # Controller job success.
                # --------------------------------------------------

                cursor.execute(
                    """
                    UPDATE zvpn.controller_jobs

                    SET
                        status='success',
                        finished_at=now(),
                        error_message=NULL

                    WHERE id=%s
                    """,
                    (
                        job["id"],
                    ),
                )


                refresh_bulk_operation_state(
                    cursor,
                    prepared[
                        "operation_id"
                    ],
                )

                job_recovery.completed(sys.modules[__name__], cursor, job)



# ------------------------------------------------------------
# Phase 5.2E: legacy failure handler removed.
# Recovery/retry decisions are owned exclusively by
# job_recovery.run().
# ------------------------------------------------------------



def process_selected_peer_state_job(job, action):
    if job["job_type"] != "vpn_peer." + action:
        raise ValueError("Job action mismatch")
    return process_job(job)


def process_disable_job(
    job,
):

    return process_selected_peer_state_job(
        job,
        "disable",
    )


def process_enable_job(
    job,
):

    return process_selected_peer_state_job(
        job,
        "enable",
    )



# ============================================================
# Controller Job Dispatcher
# ============================================================

def process_job(job):
    return job_recovery.run(job_recovery.Store(sys.modules[__name__]), job)


# ============================================================
# Health check
# ============================================================

def healthcheck():
    try:
        master_key = (
            load_master_key()
        )

        if len(master_key) != 32:
            raise RuntimeError(
                "Invalid controller master key"
            )

        with db_connect() as connection:

            with connection.cursor() as cursor:

                cursor.execute(
                    """
                    SELECT
                        current_user,
                        current_database()
                    """
                )

                database = (
                    cursor.fetchone()
                )

        settings = load_settings()

        runtime = verify_executor(
            settings
        )

        response = {
            "status": "ok",
            "database_user":
                database[
                    "current_user"
                ],
            "database":
                database[
                    "current_database"
                ],
            "executor":
                "connected",
            "wireguard_interface":
                runtime[
                    "interface"
                ],
            "wireguard_server_ip":
                runtime[
                    "server_ip"
                ],
            "wireguard_listen_port":
                runtime[
                    "listen_port"
                ],
            "peer_count":
                runtime[
                    "peer_count"
                ],
            "worker_enabled":
                WORKER_ENABLED,
        }

        print(
            json.dumps(
                response,
                separators=(",", ":"),
            )
        )

        return 0

    except Exception as exc:

        print(
            json.dumps(
                {
                    "status": "error",
                    "error_type":
                        type(exc).__name__,
                    "message":
                        str(exc),
                },
                separators=(",", ":"),
            )
        )

        return 1



# ============================================================
# ZVPN_NETWORK_POLICY_CONTROLLER_V1
#
# Per-peer server-side network authorization.
#
# Client AllowedIPs affect routing only. The database policy
# below is the desired authorization state enforced by the
# privileged executor.
# ============================================================

MAX_NETWORK_POLICY_RULES = 256


def normalize_controller_policy_rule(row):
    if not isinstance(row, dict):
        raise RuntimeError(
            "Invalid network policy rule row"
        )

    destination_type = row.get(
        "destination_type"
    )

    if destination_type not in (
        "ip",
        "cidr",
    ):
        raise RuntimeError(
            "Unsupported network policy destination type"
        )

    destination_value = str(
        row.get(
            "destination_value",
            "",
        )
    ).strip()

    try:
        if destination_type == "ip":
            address = ipaddress.ip_address(
                destination_value
            )

            if address.version != 4:
                raise ValueError

            destination_value = str(
                address
            )

        else:
            network = ipaddress.ip_network(
                destination_value,
                strict=False,
            )

            if network.version != 4:
                raise ValueError

            destination_value = str(
                network
            )

    except ValueError as exc:
        raise RuntimeError(
            "Invalid IPv4 network policy destination"
        ) from exc

    protocol = row.get(
        "protocol",
        "any",
    )

    if protocol not in (
        "any",
        "tcp",
        "udp",
        "icmp",
    ):
        raise RuntimeError(
            "Invalid network policy protocol"
        )

    priority = row.get(
        "priority",
        100,
    )

    if (
        isinstance(priority, bool)
        or not isinstance(priority, int)
        or priority < 0
        or priority > 1000000
    ):
        raise RuntimeError(
            "Invalid network policy priority"
        )

    port_start = row.get(
        "port_start"
    )

    port_end = row.get(
        "port_end"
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
            raise RuntimeError(
                f"Invalid network policy {name}"
            )

    if (
        port_end is not None
        and port_start is None
    ):
        raise RuntimeError(
            "Network policy port_end requires port_start"
        )

    if (
        port_start is not None
        and port_end is not None
        and port_end < port_start
    ):
        raise RuntimeError(
            "Invalid network policy port range"
        )

    if (
        port_start is not None
        and protocol not in (
            "tcp",
            "udp",
        )
    ):
        raise RuntimeError(
            "Network policy ports require tcp or udp"
        )

    action = row.get(
        "action"
    )

    if action not in (
        "allow",
        "drop",
    ):
        raise RuntimeError(
            "Invalid network policy action"
        )

    return {
        "priority": priority,
        "destination_type":
            destination_type,
        "destination_value":
            destination_value,
        "protocol": protocol,
        "port_start": port_start,
        "port_end": port_end,
        "action": action,
        "enabled": True,
    }


def load_enabled_peer_network_policies():
    """
    Load desired network authorization for every currently
    enabled VPN peer.

    A peer with no enabled policy is deliberately returned
    with a DROP-only desired policy.

    Multiple enabled policies for one peer are treated as
    ambiguous and also fail closed.
    """

    with db_connect() as connection:
        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT
                    p.id AS peer_id,
                    host(a.ip_address)
                        AS vpn_ip,

                    ap.id AS policy_id,
                    ap.policy_name,
                    ap.tunnel_mode,
                    ap.default_action,
                    ap.enabled
                        AS policy_enabled

                FROM zvpn.vpn_users u

                JOIN zvpn.vpn_peers p
                  ON p.vpn_user_id = u.id

                JOIN zvpn.vpn_ip_allocations a
                  ON a.peer_id = p.id
                 AND a.status = 'active'

                LEFT JOIN zvpn.access_policies ap
                  ON ap.peer_id = p.id
                 AND ap.enabled = true

                WHERE u.deleted_at IS NULL
                  AND u.status = 'active'

                  AND p.deleted_at IS NULL
                  AND p.desired_state =
                      'enabled'

                ORDER BY
                    p.id,
                    ap.id
                """
            )

            rows = cursor.fetchall()

            by_peer = {}

            for row in rows:
                peer_id = row[
                    "peer_id"
                ]

                entry = by_peer.setdefault(
                    peer_id,
                    {
                        "peer_id":
                            peer_id,
                        "vpn_ip":
                            str(
                                row[
                                    "vpn_ip"
                                ]
                            ),
                        "policies":
                            [],
                    },
                )

                if row[
                    "policy_id"
                ] is not None:
                    entry[
                        "policies"
                    ].append(
                        {
                            "policy_id":
                                row[
                                    "policy_id"
                                ],
                            "policy_name":
                                row[
                                    "policy_name"
                                ],
                            "tunnel_mode":
                                row[
                                    "tunnel_mode"
                                ],
                            "default_action":
                                row[
                                    "default_action"
                                ],
                        }
                    )

            for peer in by_peer.values():

                policies = peer[
                    "policies"
                ]

                if len(policies) != 1:
                    peer[
                        "policy_status"
                    ] = (
                        "missing"
                        if len(policies) == 0
                        else "ambiguous"
                    )

                    peer[
                        "default_action"
                    ] = "drop"

                    peer[
                        "rules"
                    ] = []

                    continue

                policy = policies[0]

                if policy[
                    "default_action"
                ] not in (
                    "allow",
                    "drop",
                ):
                    raise RuntimeError(
                        "Invalid access policy default_action"
                    )

                if policy[
                    "tunnel_mode"
                ] not in (
                    "split",
                    "full",
                    "restricted_full",
                ):
                    raise RuntimeError(
                        "Invalid access policy tunnel_mode"
                    )

                cursor.execute(
                    """
                    SELECT
                        priority,
                        destination_type,
                        destination_value,
                        protocol,
                        port_start,
                        port_end,
                        action

                    FROM zvpn.policy_rules

                    WHERE policy_id = %s
                      AND enabled = true

                    ORDER BY
                        priority,
                        id
                    """,
                    (
                        policy[
                            "policy_id"
                        ],
                    ),
                )

                rule_rows = (
                    cursor.fetchall()
                )

                if (
                    len(rule_rows)
                    > MAX_NETWORK_POLICY_RULES
                ):
                    raise RuntimeError(
                        "Too many network policy rules"
                    )

                peer[
                    "policy_status"
                ] = "configured"

                peer[
                    "policy_id"
                ] = policy[
                    "policy_id"
                ]

                peer[
                    "policy_name"
                ] = policy[
                    "policy_name"
                ]

                peer[
                    "tunnel_mode"
                ] = policy[
                    "tunnel_mode"
                ]

                peer[
                    "default_action"
                ] = policy[
                    "default_action"
                ]

                peer[
                    "rules"
                ] = [
                    normalize_controller_policy_rule(
                        rule
                    )
                    for rule in rule_rows
                ]

            return list(
                by_peer.values()
            )


def build_executor_firewall_policy_request(
    peer,
    request_prefix,
):
    if not isinstance(peer, dict):
        raise RuntimeError(
            "Invalid peer policy object"
        )

    vpn_ip = str(
        peer.get(
            "vpn_ip",
            "",
        )
    ).strip()

    try:
        address = ipaddress.ip_address(
            vpn_ip
        )

    except ValueError as exc:
        raise RuntimeError(
            "Invalid peer VPN IP"
        ) from exc

    if address.version != 4:
        raise RuntimeError(
            "Only IPv4 VPN policy is supported"
        )

    default_action = peer.get(
        "default_action"
    )

    if default_action not in (
        "allow",
        "drop",
    ):
        raise RuntimeError(
            "Invalid peer policy default action"
        )

    rules = peer.get(
        "rules"
    )

    if not isinstance(rules, list):
        raise RuntimeError(
            "Invalid peer policy rules"
        )

    return {
        "op":
            "apply_firewall_policy",

        "request_id":
            request_prefix
            + "-"
            + str(
                uuid.uuid4()
            ),

        "vpn_ip":
            str(address),

        "default_action":
            default_action,

        "rules":
            rules,
    }


# ZVPN_STRICT_FIREWALL_BOOTSTRAP_RESTORE_V1

def controller_peer_set_digest(
    addresses,
):
    """
    Match Executor nft_peer_set_digest() exactly.
    """

    normalized = sorted(
        str(
            ipaddress.ip_address(
                str(address)
            )
        )
        for address in addresses
    )

    payload = (
        "\n".join(normalized)
        + "\n"
    ).encode(
        "ascii"
    )

    return hashlib.sha256(
        payload
    ).hexdigest()


def build_executor_stage_firewall_policy_request(
    peer,
    request_prefix,
):
    """
    Reuse the validated policy compiler while selecting
    the staging operation rather than the live mutation
    operation.
    """

    request = (
        build_executor_firewall_policy_request(
            peer,
            request_prefix,
        )
    )

    request["op"] = (
        "stage_firewall_policy"
    )

    return request


def restore_firewall_framework_strict(
    reason,
):
    """
    Strict all-or-nothing firewall restoration.

    The bootstrap is installed before any nft reset.
    Every desired enabled peer must stage successfully.
    Exact peer-set activation must succeed before the
    bootstrap may be released.

    Any exception leaves the bootstrap installed.
    """

    if not isinstance(reason, str) or not reason:
        raise RuntimeError(
            "Invalid strict firewall restore reason"
        )

    install = executor_request(
        {
            "op":
                "install_firewall_bootstrap",

            "request_id":
                "bootstrap-install-"
                + str(
                    uuid.uuid4()
                ),
        }
    )

    if install.get(
        "status"
    ) != "installed":

        raise RuntimeError(
            "Unexpected bootstrap install result"
        )

    state = executor_request(
        {
            "op":
                "firewall_bootstrap_state",

            "request_id":
                "bootstrap-state-"
                + str(
                    uuid.uuid4()
                ),
        }
    )

    if (
        state.get("status")
        != "installed"
        or state.get(
            "forward_source_count"
        ) != 1
        or state.get(
            "forward_destination_count"
        ) != 1
        or state.get(
            "input_count"
        ) != 1
    ):
        raise RuntimeError(
            "Firewall bootstrap is not exactly installed"
        )

    reset = executor_request(
        {
            "op":
                "reset_firewall_staging",

            "request_id":
                "firewall-reset-"
                + str(
                    uuid.uuid4()
                ),
        }
    )

    if (
        reset.get("status")
        != "reset"
        or reset.get(
            "activation_state"
        ) != "inactive"
        or reset.get(
            "staged_peer_count"
        ) != 0
    ):
        raise RuntimeError(
            "Unexpected firewall staging reset result"
        )

    peers = (
        load_enabled_peer_network_policies()
    )

    addresses = []

    for peer in peers:

        address = str(
            ipaddress.ip_address(
                str(
                    peer[
                        "vpn_ip"
                    ]
                )
            )
        )

        addresses.append(
            address
        )

    if len(set(addresses)) != len(addresses):
        raise RuntimeError(
            "Duplicate enabled peer VPN address"
        )

    staged = 0
    fail_closed = 0

    for peer in peers:

        if peer[
            "policy_status"
        ] != "configured":

            fail_closed += 1

            log(
                "Strict firewall restore: "
                + peer[
                    "policy_status"
                ]
                + " policy for peer "
                + str(
                    peer[
                        "peer_id"
                    ]
                )
                + "; staging DROP-only policy"
            )

        request = (
            build_executor_stage_firewall_policy_request(
                peer,
                "strict-"
                + reason,
            )
        )

        result = executor_request(
            request
        )

        if result.get(
            "status"
        ) != "staged":

            raise RuntimeError(
                "Unexpected staged firewall policy result"
            )

        staged += 1

    expected_count = len(
        addresses
    )

    expected_digest = (
        controller_peer_set_digest(
            addresses
        )
    )

    activation = executor_request(
        {
            "op":
                "activate_firewall_framework",

            "request_id":
                "firewall-activate-"
                + str(
                    uuid.uuid4()
                ),

            "expected_peer_count":
                expected_count,

            "expected_peer_digest":
                expected_digest,
        }
    )

    if (
        activation.get("status")
        != "active"
        or activation.get(
            "staged_peer_count"
        ) != expected_count
        or activation.get(
            "staged_peer_digest"
        ) != expected_digest
    ):
        raise RuntimeError(
            "Firewall activation exact-set verification failed"
        )

    release = executor_request(
        {
            "op":
                "release_firewall_bootstrap",

            "request_id":
                "bootstrap-release-"
                + str(
                    uuid.uuid4()
                ),

            "expected_peer_count":
                expected_count,

            "expected_peer_digest":
                expected_digest,
        }
    )

    if (
        release.get("status")
        != "released"
    ):
        raise RuntimeError(
            "Unexpected bootstrap release result"
        )

    final_state = executor_request(
        {
            "op":
                "firewall_bootstrap_state",

            "request_id":
                "bootstrap-final-state-"
                + str(
                    uuid.uuid4()
                ),
        }
    )

    if final_state.get(
        "status"
    ) != "absent":

        raise RuntimeError(
            "Firewall bootstrap remained after verified release"
        )

    log(
        "Strict firewall restore completed: "
        f"reason={reason} "
        f"desired={expected_count} "
        f"staged={staged} "
        f"fail_closed={fail_closed}"
    )

    return {
        "status":
            "restored",

        "desired":
            expected_count,

        "staged":
            staged,

        "fail_closed":
            fail_closed,

        "expected_peer_count":
            expected_count,

        "expected_peer_digest":
            expected_digest,

        "framework_status":
            "active",

        "bootstrap_status":
            "absent",
    }



# ZVPN_FENCED_STARTUP_FIREWALL_RESTORE_V1

def reconcile_startup_firewall_strict():
    """
    Fenced callback used only through job_recovery.reconcile().

    The callback has no arguments because job_recovery.reconcile()
    owns the session advisory lock and invokes the supplied function
    directly.

    Any exception propagates to the worker, leaving the Executor
    bootstrap fail-closed.
    """

    result = (
        restore_firewall_framework_strict(
            "worker-startup"
        )
    )

    if result.get(
        "status"
    ) != "restored":
        raise RuntimeError(
            "Unexpected strict startup firewall restore result"
        )

    return result



def reconcile_enabled_peer_network_policies(
    reason,
):
    """
    Re-apply desired server-side policy to every enabled peer.

    The operation is intentionally idempotent.

    Missing or ambiguous policy state is translated into an
    explicit DROP-only executor policy.
    """

    if not isinstance(reason, str) or not reason:
        raise RuntimeError(
            "Invalid network policy reconciliation reason"
        )

    peers = (
        load_enabled_peer_network_policies()
    )

    applied = 0
    fail_closed = 0
    failed = 0

    for peer in peers:

        if peer[
            "policy_status"
        ] != "configured":

            fail_closed += 1

            log(
                "Network policy "
                + peer[
                    "policy_status"
                ]
                + " for peer "
                + str(
                    peer[
                        "peer_id"
                    ]
                )
                + "; applying DROP-only policy"
            )

        try:
            request = (
                build_executor_firewall_policy_request(
                    peer,
                    "policy-"
                    + reason,
                )
            )

            result = executor_request(
                request
            )

            if result.get(
                "status"
            ) != "applied":
                raise RuntimeError(
                    "Unexpected firewall policy executor result"
                )

            applied += 1

        except Exception as exc:
            failed += 1

            log(
                "Network policy reconciliation "
                "failed for peer "
                + str(
                    peer[
                        "peer_id"
                    ]
                )
                + ": "
                + type(exc).__name__
            )

    log(
        "Network policy reconciliation completed: "
        f"reason={reason} "
        f"desired={len(peers)} "
        f"applied={applied} "
        f"fail_closed={fail_closed} "
        f"failed={failed}"
    )

    return {
        "desired":
            len(peers),
        "applied":
            applied,
        "fail_closed":
            fail_closed,
        "failed":
            failed,
    }



# ============================================================
# Startup desired-state reconciliation
# ============================================================

def reconcile_enabled_peers_on_startup():
    """
    Re-apply every current enabled VPN peer to WireGuard.

    WireGuard runtime state is ephemeral. Database desired state
    remains authoritative. Re-applying an existing peer through
    the executor is idempotent and also restores peers that were
    lost because wg0 or the WireGuard container restarted.
    """

    log(
        "Startup peer reconciliation started"
    )

    with db_connect() as connection:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT
                    p.id AS peer_id,
                    p.public_key,
                    host(a.ip_address)
                        AS vpn_ip

                FROM zvpn.vpn_users u

                JOIN zvpn.vpn_peers p
                  ON p.vpn_user_id = u.id

                JOIN zvpn.vpn_ip_allocations a
                  ON a.peer_id = p.id
                 AND a.status = 'active'

                WHERE u.deleted_at IS NULL
                  AND u.status = 'active'

                  AND p.deleted_at IS NULL
                  AND p.desired_state =
                      'enabled'

                  AND NOT EXISTS (
                      SELECT 1 FROM zvpn.controller_jobs j
                      WHERE j.job_type='vpn_peer.regenerate'
                        AND j.resource_id=p.id
                        AND (j.status IN ('pending','running') OR
                            j.status IN ('failed','cancelled') AND
                            j.payload #>> '{_recovery,prepared,old_public_key}' = p.public_key)
                  )

                ORDER BY p.id
                """
            )

            peers = cursor.fetchall()


    reconciled = 0

    for peer in peers:

        vpn_ip = str(
            peer["vpn_ip"]
        )

        executor_request(
            {
                "op":
                    "add_peer",

                "request_id":
                    "startup-reconcile-"
                    + str(
                        uuid.uuid4()
                    ),

                "public_key":
                    peer["public_key"],

                "vpn_ip":
                    vpn_ip,
            }
        )

        reconciled += 1


    log(
        "Startup peer reconciliation completed: "
        f"{reconciled} enabled peer(s) applied"
    )

    return reconciled


# ============================================================
# Periodic desired-state reconciliation
# ============================================================


def parse_runtime_snapshot(result):
    """Validate a complete observation before classifying any absent peers."""
    if (
        not isinstance(result, dict)
        or result.get("status") != "ok"
        or not isinstance(result.get("peers"), list)
        or type(result.get("peer_count")) is not int
        or result["peer_count"] != len(result["peers"])
    ):
        raise RuntimeError("Invalid WireGuard runtime snapshot")

    snapshot = {}
    for peer in result["peers"]:
        if not isinstance(peer, dict):
            raise RuntimeError("Invalid WireGuard runtime peer")
        key = peer.get("public_key")
        if not isinstance(key, str) or not key.strip() or key in snapshot:
            raise RuntimeError("Invalid or duplicate runtime public key")
        values = {}
        for field in ("latest_handshake", "rx_bytes", "tx_bytes"):
            value = peer.get(field)
            if type(value) is not int or value < 0:
                raise RuntimeError("Invalid runtime counter")
            values[field] = value
        endpoint = peer.get("endpoint")
        values["endpoint_ip"] = None
        values["endpoint_port"] = None
        if endpoint is not None:
            if not isinstance(endpoint, str):
                raise RuntimeError("Invalid runtime endpoint")
            address, port = endpoint.rsplit(":", 1)
            values["endpoint_ip"] = str(ipaddress.ip_address(address.strip("[]")))
            values["endpoint_port"] = int(port)
            if not 1 <= values["endpoint_port"] <= 65535:
                raise RuntimeError("Invalid runtime endpoint port")
        snapshot[key] = values
    return snapshot


def collect_peer_runtime_state():
    """Observe presence and drift; never add, remove or replace a peer."""
    collected = 0
    with db_connect() as connection:
        with connection.cursor() as cursor:
            # Use the database clock before the snapshot, not its commit time.
            cursor.execute("SELECT clock_timestamp() AS collected_at")
            collected_at = cursor.fetchone()["collected_at"]
            snapshot = parse_runtime_snapshot(executor_request({
                "op": "list_peer_runtime",
                "request_id": "runtime-sync-" + str(uuid.uuid4()),
            }))
            cursor.execute("""
                SELECT id, public_key, desired_state
                FROM zvpn.vpn_peers
                ORDER BY id
            """)
            peers = cursor.fetchall()
            known_keys = {peer["public_key"] for peer in peers}
            for peer in peers:
                live = snapshot.get(peer["public_key"])
                present = live is not None
                desired = peer["desired_state"]
                actual = (
                    "present" if present
                    else "disabled" if desired == "disabled"
                    else "missing"
                )
                sync = (
                    "in_sync" if present == (desired == "enabled")
                    else "drift"
                )
                telemetry = live or {}
                handshake = telemetry.get("latest_handshake", 0)
                cursor.execute("""
                    INSERT INTO zvpn.peer_runtime_state (
                        peer_id, actual_state, sync_status,
                        endpoint_ip, endpoint_port, latest_handshake_at,
                        rx_bytes_total, tx_bytes_total, collected_at
                    )
                    SELECT p.id, %s, %s, %s, %s,
                        CASE WHEN %s > 0 THEN to_timestamp(%s) ELSE NULL END,
                        %s, %s, %s
                    FROM zvpn.vpn_peers p
                    WHERE p.id = %s AND p.public_key = %s
                      AND p.updated_at <= %s
                    ON CONFLICT (peer_id) DO UPDATE SET
                        actual_state = EXCLUDED.actual_state,
                        sync_status = EXCLUDED.sync_status,
                        endpoint_ip = EXCLUDED.endpoint_ip,
                        endpoint_port = EXCLUDED.endpoint_port,
                        latest_handshake_at = CASE
                            WHEN EXCLUDED.actual_state = 'present'
                            THEN EXCLUDED.latest_handshake_at
                            ELSE peer_runtime_state.latest_handshake_at END,
                        rx_bytes_total = CASE
                            WHEN EXCLUDED.actual_state = 'present'
                            THEN EXCLUDED.rx_bytes_total
                            ELSE peer_runtime_state.rx_bytes_total END,
                        tx_bytes_total = CASE
                            WHEN EXCLUDED.actual_state = 'present'
                            THEN EXCLUDED.tx_bytes_total
                            ELSE peer_runtime_state.tx_bytes_total END,
                        collected_at = EXCLUDED.collected_at
                    WHERE peer_runtime_state.collected_at <= EXCLUDED.collected_at
                """, (
                    actual, sync,
                    telemetry.get("endpoint_ip"), telemetry.get("endpoint_port"),
                    handshake, handshake,
                    telemetry.get("rx_bytes", 0), telemetry.get("tx_bytes", 0),
                    collected_at, peer["id"], peer["public_key"], collected_at,
                ))
                collected += cursor.rowcount
        connection.commit()
    log(
        "Runtime observations collected: "
        f"{collected}; untracked live peers: "
        f"{len(set(snapshot) - known_keys)}; no remediation performed"
    )
    return collected


def reconcile_enabled_peers_periodic():
    """
    Compare enabled database peers with the live WireGuard
    peer set.

    Missing enabled peers are restored through the executor.

    Unexpected live peers are reported only. They are never
    automatically removed by this reconciler.
    """

    live_result = executor_request(
        {
            "op": "list_peers",
            "request_id":
                "periodic-reconcile-list-"
                + str(uuid.uuid4()),
        }
    )

    live_peers = set(
        live_result.get(
            "peers",
            [],
        )
    )

    with db_connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT
                    p.id AS peer_id,
                    p.public_key,
                    host(a.ip_address)
                        AS vpn_ip
                FROM zvpn.vpn_users u

                JOIN zvpn.vpn_peers p
                  ON p.vpn_user_id = u.id

                JOIN zvpn.vpn_ip_allocations a
                  ON a.peer_id = p.id
                 AND a.status = 'active'

                WHERE u.deleted_at IS NULL
                  AND u.status = 'active'
                  AND p.deleted_at IS NULL
                  AND p.desired_state =
                      'enabled'

                  AND NOT EXISTS (
                      SELECT 1 FROM zvpn.controller_jobs j
                      WHERE j.job_type='vpn_peer.regenerate'
                        AND j.resource_id=p.id
                        AND (j.status IN ('pending','running') OR
                            j.status IN ('failed','cancelled') AND
                            j.payload #>> '{_recovery,prepared,old_public_key}' = p.public_key)
                  )

                ORDER BY p.id
                """
            )

            db_peers = cursor.fetchall()

    desired_by_key = {
        peer["public_key"]: peer
        for peer in db_peers
    }

    desired_keys = set(
        desired_by_key.keys()
    )

    missing_keys = sorted(
        desired_keys - live_peers
    )

    unexpected_keys = sorted(
        live_peers - desired_keys
    )

    restored = 0
    failed = 0

    for public_key in missing_keys:
        peer = desired_by_key[
            public_key
        ]

        try:
            executor_request(
                {
                    "op": "add_peer",
                    "request_id":
                        "periodic-reconcile-add-"
                        + str(uuid.uuid4()),
                    "public_key":
                        public_key,
                    "vpn_ip":
                        str(peer["vpn_ip"]),
                }
            )

            restored += 1

            log(
                "Periodic reconciliation restored "
                f"peer {peer['peer_id']}"
            )

        except Exception as exc:
            failed += 1

            log(
                "Periodic reconciliation failed "
                f"to restore peer "
                f"{peer['peer_id']}: "
                f"{type(exc).__name__}"
            )

    if unexpected_keys:
        log(
            "Periodic reconciliation detected "
            f"{len(unexpected_keys)} unexpected "
            "live peer(s); no automatic removal "
            "performed"
        )

    log(
        "Periodic peer reconciliation completed: "
        f"desired={len(desired_keys)} "
        f"live={len(live_peers)} "
        f"missing={len(missing_keys)} "
        f"restored={restored} "
        f"failed={failed} "
        f"unexpected={len(unexpected_keys)}"
    )

    return {
        "desired":
            len(desired_keys),
        "live":
            len(live_peers),
        "missing":
            len(missing_keys),
        "restored":
            restored,
        "failed":
            failed,
        "unexpected":
            len(unexpected_keys),
    }


# ============================================================
# Worker lifecycle
# ============================================================

def stop_handler(
    signum,
    frame,
):
    global running

    running = False


def worker_loop():
    log(
        "Controller started"
    )

    log(
        f"Worker enabled: "
        f"{WORKER_ENABLED}"
    )

    if not WORKER_ENABLED:

        log(
            "Job processing is disabled; "
            "controller is in validation mode"
        )

    next_reconcile_at = None
    next_runtime_sync_at = None

    # Phase 5.2F:
    # The first fenced reconciliation must restore the complete
    # firewall policy framework before normal periodic repair.
    startup_firewall_restore_pending = (
        WORKER_ENABLED
    )

    if WORKER_ENABLED:

        now = time.monotonic()

        next_reconcile_at = now  # first repair runs in the worker, not startup

        next_runtime_sync_at = (
            now
            + RUNTIME_SYNC_INTERVAL_SECONDS
        )

        log(
            "Periodic peer reconciliation enabled: "
            f"interval={RECONCILE_INTERVAL_SECONDS}s"
        )

        log(
            "Runtime telemetry collection enabled: "
            f"interval={RUNTIME_SYNC_INTERVAL_SECONDS}s"
        )

    while running:

        if not WORKER_ENABLED:

            time.sleep(5)
            continue

        if (
            next_runtime_sync_at is not None
            and time.monotonic()
                >= next_runtime_sync_at
        ):

            try:

                collect_peer_runtime_state()

            except Exception as exc:

                log(
                    "Runtime telemetry error: "
                    f"{type(exc).__name__}"
                )

            finally:

                next_runtime_sync_at = (
                    time.monotonic()
                    + RUNTIME_SYNC_INTERVAL_SECONDS
                )


        if (
            next_reconcile_at is not None
            and time.monotonic()
                >= next_reconcile_at
        ):
            try:

                if startup_firewall_restore_pending:

                    result = (
                        job_recovery.reconcile(
                            sys.modules[__name__],
                            reconcile_startup_firewall_strict,
                        )
                    )

                    if result is None:
                        log(
                            "Startup firewall restore deferred: "
                            "lifecycle lock busy"
                        )

                    elif result.get(
                        "status"
                    ) == "restored":

                        startup_firewall_restore_pending = False

                        log(
                            "Startup firewall restore completed "
                            "under lifecycle fence"
                        )

                    else:
                        raise RuntimeError(
                            "Unexpected fenced startup "
                            "firewall restore result"
                        )

                else:

                    job_recovery.reconcile(
                        sys.modules[__name__],
                        reconcile_enabled_peers_periodic,
                    )

            except Exception as exc:

                if startup_firewall_restore_pending:

                    log(
                        "Startup firewall restore error: "
                        f"{type(exc).__name__}"
                    )

                else:

                    log(
                        "Periodic reconciliation error: "
                        f"{type(exc).__name__}"
                    )

            finally:

                # While startup firewall restoration is still
                # pending, retry promptly instead of waiting for
                # the normal reconciliation interval.
                if startup_firewall_restore_pending:

                    next_reconcile_at = (
                        time.monotonic()
                        + min(
                            POLL_INTERVAL_SECONDS,
                            RECONCILE_INTERVAL_SECONDS,
                        )
                    )

                else:

                    next_reconcile_at = (
                        time.monotonic()
                        + RECONCILE_INTERVAL_SECONDS
                    )

        try:

            job = claim_job()

            if not job:
                time.sleep(
                    POLL_INTERVAL_SECONDS
                )
                continue

            log(
                "Claimed controller job "
                f"{job['id']}"
            )

            process_job(
                job
            )

        except Exception as exc:

            log(
                "Worker loop error: "
                f"{type(exc).__name__}"
            )

            time.sleep(
                POLL_INTERVAL_SECONDS
            )


def main():
    signal.signal(
        signal.SIGTERM,
        stop_handler,
    )

    signal.signal(
        signal.SIGINT,
        stop_handler,
    )

    if (
        len(sys.argv) > 1
        and sys.argv[1]
        == "--healthcheck"
    ):
        raise SystemExit(
            healthcheck()
        )

    if WORKER_ENABLED:
        try:
            job_recovery.start_scan(sys.modules[__name__])
        except Exception as exc:
            log("Startup recovery/reconciliation deferred: " + type(exc).__name__)

    worker_loop()


if __name__ == "__main__":
    main()
