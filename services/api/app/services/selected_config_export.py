import hashlib
import io
import os
import zipfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.db import get_connection
from app.core.config import settings

from app.services.admin_common import (
    audit_event,
)

from app.services.credential_delivery import (
    credential_aad,
    load_master_key,
)


MAX_SELECTED_USERS = settings.max_bulk_users


# ============================================================
# Exceptions
# ============================================================

class SelectedConfigExportError(Exception):
    pass


class SelectedConfigExportValidation(
    SelectedConfigExportError
):
    pass


class SelectedConfigExportNotFound(
    SelectedConfigExportError
):
    pass


class SelectedConfigExportConflict(
    SelectedConfigExportError
):
    pass


# ============================================================
# Helpers
# ============================================================

def _normalize_user_ids(
    vpn_user_ids,
):

    user_ids = [
        str(value)
        for value in vpn_user_ids
    ]

    if not user_ids:

        raise SelectedConfigExportValidation(
            "At least one VPN user must be selected"
        )

    if len(user_ids) > MAX_SELECTED_USERS:

        raise SelectedConfigExportValidation(
            f"A maximum of {MAX_SELECTED_USERS} VPN users "
            "can be downloaded at one time"
        )

    if len(set(user_ids)) != len(user_ids):

        raise SelectedConfigExportValidation(
            "Duplicate VPN user IDs are not allowed"
        )

    return sorted(user_ids)


def _selection_digest(
    user_ids,
):

    canonical = ",".join(
        user_ids
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


def _validate_plaintext_config(
    plaintext: bytes,
):

    if not plaintext.startswith(
        b"[Interface]"
    ):

        raise SelectedConfigExportError(
            "VPN configuration failed "
            "format validation"
        )

    if b"PrivateKey = " not in plaintext:

        raise SelectedConfigExportError(
            "VPN configuration private "
            "key is missing"
        )

    if b"[Peer]" not in plaintext:

        raise SelectedConfigExportError(
            "VPN configuration peer "
            "section is missing"
        )

    if b"Endpoint = " not in plaintext:

        raise SelectedConfigExportError(
            "VPN configuration endpoint "
            "is missing"
        )


# ============================================================
# Selected VPN Config ZIP Export
# ============================================================

def export_selected_configs(
    *,
    vpn_user_ids,
    actor_console_user_id,
    source_ip=None,
):

    user_ids = _normalize_user_ids(
        vpn_user_ids
    )

    selection_digest = (
        _selection_digest(
            user_ids
        )
    )

    master_key = load_master_key()

    zip_content = None
    zip_filename = None
    exported_count = 0

    with get_connection() as connection:

        with connection.transaction():

            with connection.cursor() as cursor:

                # ----------------------------------------------------
                # Lock selected VPN users in deterministic order.
                # ----------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        id,
                        username,
                        status,
                        deleted_at

                    FROM
                        zvpn.vpn_users

                    WHERE
                        id = ANY(
                            %s::uuid[]
                        )

                    ORDER BY
                        id

                    FOR UPDATE
                    """,
                    (
                        user_ids,
                    ),
                )

                users = cursor.fetchall()

                found_ids = {
                    str(row["id"])
                    for row in users
                }

                missing_ids = [
                    value
                    for value in user_ids
                    if value not in found_ids
                ]

                if missing_ids:

                    raise (
                        SelectedConfigExportNotFound(
                            "One or more selected VPN "
                            "users were not found: "
                            + ", ".join(
                                missing_ids
                            )
                        )
                    )

                # ----------------------------------------------------
                # Do not export credentials while an asynchronous
                # selected-user operation is still active.
                # ----------------------------------------------------

                cursor.execute(
                    """
                    SELECT DISTINCT
                        bo.id,
                        bo.operation_type

                    FROM
                        zvpn.bulk_operations bo

                    JOIN
                        zvpn.bulk_operation_items boi
                    ON
                        boi.bulk_operation_id =
                            bo.id

                    WHERE
                        bo.status IN (
                            'queued',
                            'processing'
                        )

                    AND
                        boi.vpn_user_id = ANY(
                            %s::uuid[]
                        )

                    LIMIT 1
                    """,
                    (
                        user_ids,
                    ),
                )

                active_operation = (
                    cursor.fetchone()
                )

                if active_operation:

                    raise (
                        SelectedConfigExportConflict(
                            "One or more selected VPN "
                            "users belong to an active "
                            "bulk operation"
                        )
                    )

                # ----------------------------------------------------
                # Fetch and lock current peer + current credential.
                #
                # Exactly one current peer/credential relationship
                # must exist for every selected VPN user.
                # ----------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        u.id AS vpn_user_id,
                        u.username,
                        u.status AS user_status,
                        u.deleted_at AS user_deleted_at,

                        p.id AS peer_id,
                        p.desired_state,
                        p.credential_version,
                        p.config_delivery_status,

                        c.id AS credential_id,
                        c.encryption_algorithm,
                        c.encrypted_config,
                        c.nonce,
                        c.expires_at,
                        c.delivered_at,
                        c.revoked_at,

                        (
                            c.expires_at <= now()
                        ) AS is_expired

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
                        u.id = ANY(
                            %s::uuid[]
                        )

                    ORDER BY
                        u.id,
                        p.id

                    FOR UPDATE OF p, c
                    """,
                    (
                        user_ids,
                    ),
                )

                rows = cursor.fetchall()

                returned_ids = {
                    str(row["vpn_user_id"])
                    for row in rows
                }

                if (
                    len(rows) != len(user_ids)
                    or returned_ids
                    != set(user_ids)
                ):

                    raise (
                        SelectedConfigExportConflict(
                            "One or more selected VPN "
                            "users do not have exactly "
                            "one downloadable current "
                            "VPN configuration"
                        )
                    )

                decrypted_configs = []

                # ----------------------------------------------------
                # Validate ALL credentials before consuming ANY.
                # ----------------------------------------------------

                for row in rows:

                    from app.services.mail_jobs import guard_mail_delivery
                    guard_mail_delivery(cursor, row, SelectedConfigExportConflict)

                    username = row[
                        "username"
                    ]

                    if (
                        row["user_deleted_at"]
                        is not None
                    ):

                        raise (
                            SelectedConfigExportConflict(
                                "VPN user has been "
                                "deleted: "
                                + username
                            )
                        )

                    if (
                        row["user_status"]
                        != "active"
                    ):

                        raise (
                            SelectedConfigExportConflict(
                                "VPN user is not active: "
                                + username
                            )
                        )

                    if (
                        row["desired_state"]
                        != "enabled"
                    ):

                        raise (
                            SelectedConfigExportConflict(
                                "VPN peer is not enabled: "
                                + username
                            )
                        )

                    if (
                        row["revoked_at"]
                        is not None
                    ):

                        raise (
                            SelectedConfigExportConflict(
                                "VPN configuration has "
                                "been revoked: "
                                + username
                            )
                        )

                    if (
                        row["delivered_at"]
                        is not None
                    ):

                        raise (
                            SelectedConfigExportConflict(
                                "VPN configuration has "
                                "already been downloaded: "
                                + username
                            )
                        )

                    if row["is_expired"]:

                        raise (
                            SelectedConfigExportConflict(
                                "VPN configuration has "
                                "expired: "
                                + username
                            )
                        )

                    if (
                        row[
                            "config_delivery_status"
                        ]
                        != "available_once"
                    ):

                        raise (
                            SelectedConfigExportConflict(
                                "VPN configuration is not "
                                "available for download: "
                                + username
                            )
                        )

                    if (
                        row[
                            "encryption_algorithm"
                        ]
                        != "AES-256-GCM"
                    ):

                        raise (
                            SelectedConfigExportError(
                                "Unsupported credential "
                                "encryption algorithm"
                            )
                        )

                    try:

                        nonce = bytes(
                            row["nonce"]
                        )

                        encrypted_config = bytes(
                            row[
                                "encrypted_config"
                            ]
                        )

                    except Exception as exc:

                        raise (
                            SelectedConfigExportError(
                                "Encrypted credential "
                                "data is invalid"
                            )
                        ) from exc

                    if len(nonce) != 12:

                        raise (
                            SelectedConfigExportError(
                                "Credential nonce has "
                                "invalid length"
                            )
                        )

                    if len(encrypted_config) < 16:

                        raise (
                            SelectedConfigExportError(
                                "Encrypted VPN "
                                "configuration is invalid"
                            )
                        )

                    aad = credential_aad(
                        row["peer_id"],
                        row[
                            "credential_version"
                        ],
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

                        raise (
                            SelectedConfigExportError(
                                "Unable to decrypt VPN "
                                "configuration"
                            )
                        ) from exc

                    _validate_plaintext_config(
                        plaintext
                    )

                    decrypted_configs.append(
                        {
                            "row":
                                row,

                            "plaintext":
                                plaintext,

                            "encrypted_length":
                                len(
                                    encrypted_config
                                ),
                        }
                    )

                # ----------------------------------------------------
                # Build the complete ZIP in memory BEFORE consuming
                # any credential.
                # ----------------------------------------------------

                buffer = io.BytesIO()

                try:

                    with zipfile.ZipFile(
                        buffer,
                        mode="w",
                        compression=
                            zipfile.ZIP_DEFLATED,
                        compresslevel=6,
                        allowZip64=True,
                    ) as archive:

                        for item in (
                            decrypted_configs
                        ):

                            username = (
                                item["row"][
                                    "username"
                                ]
                            )

                            archive.writestr(
                                f"{username}.conf",
                                item["plaintext"],
                            )

                    zip_content = (
                        buffer.getvalue()
                    )

                except Exception as exc:

                    raise (
                        SelectedConfigExportError(
                            "Unable to create selected "
                            "configuration ZIP"
                        )
                    ) from exc

                finally:

                    buffer.close()

                if not zip_content:

                    raise (
                        SelectedConfigExportError(
                            "Generated configuration "
                            "ZIP is empty"
                        )
                    )

                # ----------------------------------------------------
                # ZIP exists successfully in memory.
                #
                # Now consume ALL selected credentials atomically.
                # ----------------------------------------------------

                for item in decrypted_configs:

                    from app.services.bulk_archive import archive_for_user
                    archive_for_user(cursor,item['row']['vpn_user_id'])

                    row = item["row"]

                    destroyed_ciphertext = (
                        os.urandom(
                            max(
                                item[
                                    "encrypted_length"
                                ],
                                32,
                            )
                        )
                    )

                    destroyed_nonce = (
                        os.urandom(12)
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
                            row[
                                "credential_id"
                            ],
                        ),
                    )

                    if cursor.rowcount != 1:

                        raise (
                            SelectedConfigExportConflict(
                                "A VPN configuration "
                                "became unavailable "
                                "during export"
                            )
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

                        AND
                            config_delivery_status =
                                'available_once'
                        """,
                        (
                            row["peer_id"],
                        ),
                    )

                    if cursor.rowcount != 1:

                        raise (
                            SelectedConfigExportError(
                                "Unable to update VPN "
                                "peer delivery state"
                            )
                        )

                exported_count = len(
                    decrypted_configs
                )

                zip_filename = (
                    "zerohackvpn_selected_"
                    + selection_digest[:12]
                    + "_configs.zip"
                )

                # ----------------------------------------------------
                # Audit metadata only.
                #
                # No plaintext configuration, private key or
                # decrypted credential content is logged.
                # ----------------------------------------------------

                audit_event(
                    cursor,
                    actor_console_user_id=
                        actor_console_user_id,

                    action=
                        "vpn_user.selected_config_download",

                    resource_type=
                        "vpn_user_selection",

                    resource_id=None,

                    source_ip=
                        source_ip,

                    result=
                        "success",

                    details={
                        "selection_digest":
                            selection_digest,

                        "exported_users":
                            exported_count,

                        "archive_filename":
                            zip_filename,

                        "archive_size_bytes":
                            len(zip_content),
                    },
                )

        # Transaction commits here.

    return {
        "filename":
            zip_filename,

        "content":
            zip_content,

        "exported_users":
            exported_count,

        "selection_digest":
            selection_digest,
    }
