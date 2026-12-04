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


# ============================================================
# Exceptions
# ============================================================

class BulkConfigExportError(Exception):
    pass


class BulkConfigExportNotFound(
    BulkConfigExportError
):
    pass


class BulkConfigExportConflict(
    BulkConfigExportError
):
    pass


# ============================================================
# Configuration validation
# ============================================================

def _validate_plaintext_config(
    plaintext: bytes,
):

    if not plaintext.startswith(
        b"[Interface]"
    ):

        raise BulkConfigExportError(
            "VPN configuration failed "
            "format validation"
        )

    if b"PrivateKey = " not in plaintext:

        raise BulkConfigExportError(
            "VPN configuration private "
            "key is missing"
        )

    if b"[Peer]" not in plaintext:

        raise BulkConfigExportError(
            "VPN configuration peer "
            "section is missing"
        )

    if b"Endpoint = " not in plaintext:

        raise BulkConfigExportError(
            "VPN configuration endpoint "
            "is missing"
        )


# ============================================================
# Bulk Config ZIP Export
# ============================================================

def export_import_configs(
    *,
    import_id,
    actor_console_user_id,
    source_ip=None,
):

    master_key = load_master_key()

    zip_content = None
    zip_filename = None
    exported_count = 0

    with get_connection() as connection:

        with connection.transaction():

            with connection.cursor() as cursor:

                # ----------------------------------------------------
                # Lock import batch.
                # ----------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        id,
                        original_filename,
                        total_rows,
                        valid_rows,
                        error_rows,
                        status

                    FROM
                        zvpn.bulk_user_imports

                    WHERE
                        id = %s

                    FOR UPDATE
                    """,
                    (
                        import_id,
                    ),
                )

                bulk_import = cursor.fetchone()

                if not bulk_import:

                    raise BulkConfigExportNotFound(
                        "Bulk import not found"
                    )

                # ----------------------------------------------------
                # Determine exact number of VPN users created from
                # this import.
                # ----------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        COUNT(*) AS created_users

                    FROM
                        zvpn.bulk_user_import_rows

                    WHERE
                        import_id = %s

                    AND
                        vpn_user_id IS NOT NULL
                    """,
                    (
                        import_id,
                    ),
                )

                created_users = (
                    cursor.fetchone()[
                        "created_users"
                    ]
                )

                if created_users == 0:

                    raise BulkConfigExportConflict(
                        "This import batch has no "
                        "created VPN users"
                    )

                if created_users > settings.max_bulk_users:

                    raise BulkConfigExportConflict(
                        "This import batch contains "
                        f"{created_users} created VPN users. "
                        "Maximum supported batch export is "
                        f"{settings.max_bulk_users}."
                    )

                # ----------------------------------------------------
                # Fetch and lock every current credential belonging
                # to the exact VPN users created by this import.
                #
                # No username matching is used.
                # ----------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        bir.id AS import_row_id,
                        bir.csv_row_number,
                        bir.vpn_user_id,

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
                        zvpn.bulk_user_import_rows bir

                    JOIN
                        zvpn.vpn_users u
                    ON
                        u.id = bir.vpn_user_id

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
                        bir.import_id = %s

                    AND
                        bir.vpn_user_id IS NOT NULL

                    ORDER BY
                        bir.csv_row_number

                    FOR UPDATE OF p, c
                    """,
                    (
                        import_id,
                    ),
                )

                rows = cursor.fetchall()

                # ----------------------------------------------------
                # All-or-nothing requirement.
                #
                # If even one created user does not currently have
                # a complete peer + credential relationship,
                # export nothing.
                # ----------------------------------------------------

                if len(rows) != created_users:

                    raise BulkConfigExportConflict(
                        "Not all users in this import "
                        "have downloadable VPN "
                        "configurations"
                    )

                decrypted_configs = []

                # ----------------------------------------------------
                # Validate every credential BEFORE consuming any.
                # ----------------------------------------------------

                for row in rows:

                    from app.services.mail_jobs import guard_mail_delivery
                    guard_mail_delivery(cursor, row, BulkConfigExportConflict)

                    username = row["username"]

                    if (
                        row["user_deleted_at"]
                        is not None
                    ):

                        raise BulkConfigExportConflict(
                            "VPN user has been deleted: "
                            + username
                        )

                    if (
                        row["user_status"]
                        != "active"
                    ):

                        raise BulkConfigExportConflict(
                            "VPN user is not active: "
                            + username
                        )

                    if (
                        row["desired_state"]
                        != "enabled"
                    ):

                        raise BulkConfigExportConflict(
                            "VPN peer is not enabled: "
                            + username
                        )

                    if (
                        row["revoked_at"]
                        is not None
                    ):

                        raise BulkConfigExportConflict(
                            "VPN configuration has "
                            "been revoked: "
                            + username
                        )

                    if (
                        row["delivered_at"]
                        is not None
                    ):

                        raise BulkConfigExportConflict(
                            "VPN configuration has "
                            "already been downloaded: "
                            + username
                        )

                    if row["is_expired"]:

                        raise BulkConfigExportConflict(
                            "VPN configuration has "
                            "expired: "
                            + username
                        )

                    if (
                        row[
                            "config_delivery_status"
                        ]
                        != "available_once"
                    ):

                        raise BulkConfigExportConflict(
                            "VPN configuration is not "
                            "available for download: "
                            + username
                        )

                    if (
                        row[
                            "encryption_algorithm"
                        ]
                        != "AES-256-GCM"
                    ):

                        raise BulkConfigExportError(
                            "Unsupported credential "
                            "encryption algorithm"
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

                        raise BulkConfigExportError(
                            "Encrypted credential data "
                            "is invalid"
                        ) from exc

                    if len(nonce) != 12:

                        raise BulkConfigExportError(
                            "Credential nonce has "
                            "invalid length"
                        )

                    if (
                        len(encrypted_config)
                        < 16
                    ):

                        raise BulkConfigExportError(
                            "Encrypted VPN "
                            "configuration is invalid"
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

                        raise BulkConfigExportError(
                            "Unable to decrypt VPN "
                            "configuration"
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
                # Build entire ZIP in memory BEFORE consuming
                # credentials.
                #
                # If ZIP creation fails, transaction rolls back and
                # all credentials remain downloadable.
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

                    raise BulkConfigExportError(
                        "Unable to create bulk "
                        "configuration ZIP"
                    ) from exc

                finally:

                    buffer.close()

                if not zip_content:

                    raise BulkConfigExportError(
                        "Generated configuration ZIP "
                        "is empty"
                    )

                # ----------------------------------------------------
                # ZIP successfully exists in memory.
                #
                # Now consume every one-time credential.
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
                            BulkConfigExportConflict(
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

                        raise BulkConfigExportError(
                            "Unable to update VPN "
                            "peer delivery state"
                        )

                exported_count = len(
                    decrypted_configs
                )

                zip_filename = (
                    "zerohackvpn_"
                    + str(import_id)
                    + "_configs.zip"
                )

                # ----------------------------------------------------
                # Audit metadata only.
                #
                # NEVER write plaintext configurations,
                # private keys or decrypted content to audit logs.
                # ----------------------------------------------------

                audit_event(
                    cursor,
                    actor_console_user_id=
                        actor_console_user_id,

                    action=
                        "vpn_user.bulk_config_download",

                    resource_type=
                        "bulk_user_import",

                    resource_id=
                        import_id,

                    source_ip=
                        source_ip,

                    result=
                        "success",

                    details={
                        "import_id":
                            str(import_id),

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
    }
