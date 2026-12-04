import base64
import os
import re

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.db import get_connection


MASTER_KEY_FILE = os.getenv(
    "CONTROLLER_MASTER_KEY_FILE",
    "/run/secrets/controller_credential_master_key",
)

USERNAME_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
)


# ============================================================
# Exceptions
# ============================================================

class CredentialDeliveryError(Exception):
    pass


class CredentialNotFound(CredentialDeliveryError):
    pass


class CredentialUnavailable(CredentialDeliveryError):
    pass


# ============================================================
# Encryption Key
# ============================================================

def load_master_key():

    try:

        with open(
            MASTER_KEY_FILE,
            "r",
            encoding="utf-8",
        ) as handle:

            encoded = handle.read().strip()

    except OSError as exc:

        raise CredentialDeliveryError(
            "Credential encryption key is unavailable"
        ) from exc

    try:

        key = base64.b64decode(
            encoded,
            validate=True,
        )

    except Exception as exc:

        raise CredentialDeliveryError(
            "Credential encryption key is invalid"
        ) from exc

    if len(key) != 32:

        raise CredentialDeliveryError(
            "Credential encryption key "
            "must decode to 32 bytes"
        )

    return key


# ============================================================
# AES-GCM Associated Data
# Must exactly match controller encryption logic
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


# ============================================================
# Consume One-Time WireGuard Configuration
# ============================================================

def consume_one_time_config(
    username: str,
):

    username = username.strip()

    if not USERNAME_RE.fullmatch(username):

        raise CredentialNotFound(
            "VPN user was not found"
        )

    master_key = load_master_key()

    with get_connection() as connection:

        with connection.transaction():

            with connection.cursor() as cursor:

                # ------------------------------------------------
                # Lock both peer and credential.
                #
                # This prevents two simultaneous API requests
                # from consuming the same configuration.
                # ------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        u.id AS vpn_user_id,
                        u.username,
                        u.status AS user_status,

                        p.id AS peer_id,
                        p.desired_state,
                        p.credential_version,
                        p.config_delivery_status,

                        c.id AS credential_id,
                        c.encryption_algorithm,
                        c.encrypted_config,
                        c.nonce,
                        c.created_at,
                        c.expires_at,
                        c.delivered_at,
                        c.revoked_at,

                        (c.expires_at <= now())
                            AS is_expired

                    FROM
                        zvpn.vpn_users u

                    JOIN
                        zvpn.vpn_peers p
                    ON
                        p.vpn_user_id = u.id
                    AND
                        p.deleted_at IS NULL

                    JOIN
                        zvpn.peer_one_time_credentials c
                    ON
                        c.peer_id = p.id
                    AND
                        c.credential_version =
                            p.credential_version

                    WHERE
                        lower(u.username) =
                            lower(%s)

                    AND
                        u.deleted_at IS NULL

                    ORDER BY
                        p.created_at DESC

                    LIMIT 1

                    FOR UPDATE OF p, c
                    """,
                    (
                        username,
                    ),
                )

                row = cursor.fetchone()

                if not row:

                    raise CredentialNotFound(
                        "One-time VPN configuration "
                        "was not found"
                    )

                # ------------------------------------------------
                # User / Peer State Validation
                # ------------------------------------------------

                from app.services.mail_jobs import guard_mail_delivery
                guard_mail_delivery(cursor, row, CredentialUnavailable)

                if row["user_status"] != "active":

                    raise CredentialUnavailable(
                        "VPN user is not active"
                    )

                if row["desired_state"] != "enabled":

                    raise CredentialUnavailable(
                        "VPN peer is not enabled"
                    )

                # ------------------------------------------------
                # One-Time Credential State
                # ------------------------------------------------

                if row["revoked_at"] is not None:

                    raise CredentialUnavailable(
                        "VPN configuration has been revoked"
                    )

                if row["delivered_at"] is not None:

                    raise CredentialUnavailable(
                        "VPN configuration has already "
                        "been downloaded"
                    )

                if row["is_expired"]:

                    raise CredentialUnavailable(
                        "VPN configuration has expired"
                    )

                if (
                    row["config_delivery_status"]
                    != "available_once"
                ):

                    raise CredentialUnavailable(
                        "VPN configuration is not "
                        "available for download"
                    )

                if (
                    row["encryption_algorithm"]
                    != "AES-256-GCM"
                ):

                    raise CredentialDeliveryError(
                        "Unsupported credential "
                        "encryption algorithm"
                    )

                # ------------------------------------------------
                # Encrypted Data Validation
                # ------------------------------------------------

                try:

                    nonce = bytes(
                        row["nonce"]
                    )

                    encrypted_config = bytes(
                        row["encrypted_config"]
                    )

                except Exception as exc:

                    raise CredentialDeliveryError(
                        "Encrypted credential data "
                        "is invalid"
                    ) from exc

                if len(nonce) != 12:

                    raise CredentialDeliveryError(
                        "Credential nonce has "
                        "invalid length"
                    )

                if len(encrypted_config) < 16:

                    raise CredentialDeliveryError(
                        "Encrypted VPN configuration "
                        "is invalid"
                    )

                # ------------------------------------------------
                # Decrypt In Memory Only
                # ------------------------------------------------

                aad = credential_aad(
                    row["peer_id"],
                    row["credential_version"],
                )

                try:

                    plaintext = AESGCM(
                        master_key
                    ).decrypt(
                        nonce,
                        encrypted_config,
                        aad,
                    )

                except Exception as exc:

                    raise CredentialDeliveryError(
                        "Unable to decrypt VPN "
                        "configuration"
                    ) from exc

                # ------------------------------------------------
                # Basic Configuration Integrity Validation
                # ------------------------------------------------

                if not plaintext.startswith(
                    b"[Interface]"
                ):

                    raise CredentialDeliveryError(
                        "VPN configuration failed "
                        "format validation"
                    )

                if b"PrivateKey = " not in plaintext:

                    raise CredentialDeliveryError(
                        "VPN configuration private "
                        "key is missing"
                    )

                if b"[Peer]" not in plaintext:

                    raise CredentialDeliveryError(
                        "VPN configuration peer "
                        "section is missing"
                    )

                if b"Endpoint = " not in plaintext:

                    raise CredentialDeliveryError(
                        "VPN configuration endpoint "
                        "is missing"
                    )

                # ------------------------------------------------
                # Destroy Stored Recoverable Ciphertext
                #
                # The original encrypted configuration is
                # overwritten before the transaction commits.
                #
                # This means:
                #
                #   First request  -> configuration returned
                #   Second request -> blocked
                #
                # If the HTTP connection is lost after consumption,
                # the credential must be regenerated rather than
                # downloaded again.
                # ------------------------------------------------

                from app.services.bulk_archive import archive_for_user
                archive_for_user(cursor,row['vpn_user_id'])
                destroyed_ciphertext = os.urandom(
                    max(
                        len(encrypted_config),
                        32,
                    )
                )

                destroyed_nonce = os.urandom(
                    12
                )

                cursor.execute(
                    """
                    UPDATE
                        zvpn.peer_one_time_credentials

                    SET
                        encrypted_config = %s,
                        nonce = %s,
                        delivered_at = now()

                    WHERE
                        id = %s

                    AND
                        delivered_at IS NULL

                    AND
                        revoked_at IS NULL
                    """,
                    (
                        destroyed_ciphertext,
                        destroyed_nonce,
                        row["credential_id"],
                    ),
                )

                if cursor.rowcount != 1:

                    raise CredentialUnavailable(
                        "VPN configuration is "
                        "no longer available"
                    )

                cursor.execute(
                    """
                    UPDATE
                        zvpn.vpn_peers

                    SET
                        config_delivery_status =
                            'delivered'

                    WHERE
                        id = %s
                    """,
                    (
                        row["peer_id"],
                    ),
                )

                if cursor.rowcount != 1:

                    raise CredentialDeliveryError(
                        "Unable to update VPN peer "
                        "delivery state"
                    )

        # Transaction commits here.

    # ------------------------------------------------------------
    # Do not log plaintext or private key.
    # ------------------------------------------------------------

    return {
        "username":
            row["username"],

        "filename":
            f"{row['username']}.conf",

        "content":
            plaintext,
    }
