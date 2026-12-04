from app.services.job_lock import lock_lifecycle

import json

from psycopg.errors import UniqueViolation

from app.db import get_connection
from app.core.config import settings


class BulkCreateError(Exception):
    pass


class BulkImportNotFound(BulkCreateError):
    pass


def queue_bulk_creation(import_id: str):

    try:

        with get_connection() as connection:

            with connection.cursor() as cursor:
                lock_lifecycle(cursor, BulkCreateError)

                # --------------------------------------------------
                # Lock the import so two requests cannot provision
                # the same import simultaneously.
                # --------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        id,
                        original_filename,
                        total_rows,
                        valid_rows,
                        error_rows,
                        status
                    FROM zvpn.bulk_user_imports
                    WHERE id = %s
                    FOR UPDATE
                    """,
                    (import_id,),
                )

                bulk_import = cursor.fetchone()

                if not bulk_import:
                    raise BulkImportNotFound(
                        f"Bulk import {import_id} was not found"
                    )


                # --------------------------------------------------
                # Idempotency protection.
                #
                # Clicking Create Bulk Users twice must NOT create
                # duplicate VPN users, IPs or controller jobs.
                # --------------------------------------------------

                if bulk_import["status"] in (
                    "queued",
                    "processing",
                    "completed",
                    "partial_failed",
                ):

                    cursor.execute(
                        """
                        SELECT COUNT(*) AS queued_users
                        FROM zvpn.bulk_user_import_rows
                        WHERE import_id = %s
                        AND controller_job_id IS NOT NULL
                        """,
                        (import_id,),
                    )

                    queued = cursor.fetchone()["queued_users"]

                    return {
                        "import_id": import_id,
                        "status": bulk_import["status"],
                        "queued_users": queued,
                        "idempotent": True,
                        "message":
                            "Bulk import has already been submitted",
                    }


                if bulk_import["status"] != "validated":

                    raise BulkCreateError(
                        "Bulk import cannot be created because its "
                        f"current status is '{bulk_import['status']}'"
                    )


                if bulk_import["valid_rows"] > settings.max_bulk_users:

                    raise BulkCreateError(
                        "Bulk import contains "
                        f"{bulk_import['valid_rows']} valid users. "
                        "Maximum supported per import is "
                        f"{settings.max_bulk_users}."
                    )

                if bulk_import["error_rows"] != 0:

                    raise BulkCreateError(
                        "Bulk import contains validation errors"
                    )


                # --------------------------------------------------
                # Lock all validated rows.
                # --------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        id,
                        csv_row_number,
                        serial_no,
                        username,
                        host(ip_address) AS ip_address,
                        actual_username,
                        email_id,
                        remark,
                        validation_status,
                        provisioning_status
                    FROM zvpn.bulk_user_import_rows
                    WHERE import_id = %s
                    ORDER BY csv_row_number
                    FOR UPDATE
                    """,
                    (import_id,),
                )

                rows = cursor.fetchall()

                if not rows:

                    raise BulkCreateError(
                        "Bulk import contains no staged rows"
                    )


                if len(rows) != bulk_import["valid_rows"]:

                    raise BulkCreateError(
                        "Bulk import row count does not match "
                        "the validated row count"
                    )


                for row in rows:

                    if row["validation_status"] != "valid":

                        raise BulkCreateError(
                            f"CSV row {row['csv_row_number']} "
                            "is not in valid state"
                        )

                    if row["provisioning_status"] != "not_started":

                        raise BulkCreateError(
                            f"CSV row {row['csv_row_number']} "
                            "has already entered provisioning"
                        )


                # --------------------------------------------------
                # Obtain primary IP pool.
                # --------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        id,
                        vpn_cidr::text AS vpn_cidr,
                        host(server_ip) AS server_ip,
                        enabled
                    FROM zvpn.ip_pools
                    WHERE pool_name = 'primary-wireguard-pool'
                    AND enabled = true
                    LIMIT 1
                    """
                )

                pool = cursor.fetchone()

                if not pool:

                    raise BulkCreateError(
                        "Enabled primary WireGuard IP pool "
                        "was not found"
                    )


                # --------------------------------------------------
                # SECOND conflict check.
                #
                # Validation may have happened several minutes ago.
                # Another administrator could have created a user
                # or consumed an IP after validation.
                # --------------------------------------------------

                usernames = [
                    row["username"].lower()
                    for row in rows
                ]

                requested_ips = [
                    row["ip_address"]
                    for row in rows
                ]


                cursor.execute(
                    """
                    SELECT username
                    FROM zvpn.vpn_users
                    WHERE deleted_at IS NULL
                    AND lower(username) = ANY(%s)
                    """,
                    (usernames,),
                )

                username_conflicts = [
                    row["username"]
                    for row in cursor.fetchall()
                ]


                cursor.execute(
                    """
                    SELECT host(ip_address) AS ip_address
                    FROM zvpn.vpn_ip_allocations
                    WHERE status = 'active'
                    AND host(ip_address) = ANY(%s)
                    """,
                    (requested_ips,),
                )

                ip_conflicts = [
                    row["ip_address"]
                    for row in cursor.fetchall()
                ]


                if username_conflicts or ip_conflicts:

                    details = []

                    if username_conflicts:

                        details.append(
                            "Username conflict(s): "
                            + ", ".join(username_conflicts)
                        )

                    if ip_conflicts:

                        details.append(
                            "IP conflict(s): "
                            + ", ".join(ip_conflicts)
                        )

                    raise BulkCreateError(
                        "Bulk import must be revalidated. "
                        + " | ".join(details)
                    )


                queued_users = 0


                # --------------------------------------------------
                # Create desired state.
                #
                # IMPORTANT:
                # User starts DISABLED.
                #
                # It becomes ACTIVE only after controller has
                # successfully created/hot-added the WireGuard peer.
                # --------------------------------------------------

                for row in rows:

                    cursor.execute(
                        """
                        INSERT INTO zvpn.vpn_users (
                            username,
                            display_name,
                            email_id,
                            notes,
                            status
                        )
                        VALUES (
                            %s,
                            %s,
                            %s,
                            %s,
                            'disabled'
                        )
                        RETURNING id
                        """,
                        (
                            row["username"],
                            row["actual_username"],
                            row["email_id"],
                            row["remark"],
                        ),
                    )

                    vpn_user_id = cursor.fetchone()["id"]


                    # ----------------------------------------------
                    # Reserve the requested IP.
                    #
                    # peer_id remains NULL until controller creates
                    # the real WireGuard peer.
                    # ----------------------------------------------

                    reserved_reason = (
                        f"bulk-import:{import_id};"
                        f"row:{row['id']};"
                        f"username:{row['username']}"
                    )


                    cursor.execute(
                        """
                        INSERT INTO zvpn.vpn_ip_allocations (
                            pool_id,
                            peer_id,
                            ip_address,
                            allocation_type,
                            status,
                            reserved_reason
                        )
                        VALUES (
                            %s,
                            NULL,
                            %s::inet,
                            'reserved',
                            'active',
                            %s
                        )
                        RETURNING id
                        """,
                        (
                            pool["id"],
                            row["ip_address"],
                            reserved_reason,
                        ),
                    )

                    ip_allocation_id = cursor.fetchone()["id"]


                    # ----------------------------------------------
                    # Create controller job.
                    #
                    # NO PRIVATE KEY is placed in this payload.
                    # ----------------------------------------------

                    payload = {
                        "import_id": import_id,
                        "import_row_id": str(row["id"]),
                        "vpn_user_id": str(vpn_user_id),
                        "requested_ip": row["ip_address"],
                        "ip_allocation_id":
                            str(ip_allocation_id),
                    }


                    cursor.execute(
                        """
                        INSERT INTO zvpn.controller_jobs (
                            job_type,
                            resource_type,
                            resource_id,
                            payload,
                            status
                        )
                        VALUES (
                            'vpn_peer.provision',
                            'vpn_user',
                            %s,
                            %s::jsonb,
                            'pending'
                        )
                        RETURNING id
                        """,
                        (
                            vpn_user_id,
                            json.dumps(payload),
                        ),
                    )

                    controller_job_id = cursor.fetchone()["id"]


                    # ----------------------------------------------
                    # Link all desired-state objects back to the
                    # exact CSV row.
                    # ----------------------------------------------

                    cursor.execute(
                        """
                        UPDATE zvpn.bulk_user_import_rows
                        SET
                            vpn_user_id = %s,
                            ip_allocation_id = %s,
                            controller_job_id = %s,
                            provisioning_status = 'queued'
                        WHERE id = %s
                        """,
                        (
                            vpn_user_id,
                            ip_allocation_id,
                            controller_job_id,
                            row["id"],
                        ),
                    )

                    queued_users += 1


                # --------------------------------------------------
                # Mark entire import queued.
                # --------------------------------------------------

                cursor.execute(
                    """
                    UPDATE zvpn.bulk_user_imports
                    SET
                        status = 'queued',
                        queued_at = now(),
                        failure_reason = NULL
                    WHERE id = %s
                    """,
                    (import_id,),
                )


            connection.commit()


        return {
            "import_id": import_id,
            "status": "queued",
            "queued_users": queued_users,
            "idempotent": False,
            "message":
                "Bulk users successfully queued "
                "for controller provisioning",
        }


    except UniqueViolation as exc:

        raise BulkCreateError(
            "A username or VPN IP conflict occurred while "
            "queuing the bulk import. "
            "No users from this request were created. "
            "Revalidate the CSV and try again."
        ) from exc
