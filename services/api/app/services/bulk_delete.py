from app.services.job_lock import lock_lifecycle

import json

from app.db import get_connection

from app.services.admin_common import (
    audit_event,
)


class BulkDeleteError(Exception):
    pass


class BulkDeleteNotFound(BulkDeleteError):
    pass


class BulkDeleteConflict(BulkDeleteError):
    pass


def _operation_summary(
    cursor,
    operation_id,
):

    cursor.execute(
        """
        SELECT
            bo.id,
            bo.operation_type,
            bo.source_type,
            bo.source_import_id,
            bo.status,
            bo.total_items,
            bo.failure_reason,
            bo.created_at,
            bo.started_at,
            bo.completed_at,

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
                ) AS successful_items,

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
                ) AS cancelled_items,
            COUNT(boi.id) FILTER (WHERE boi.status IN ('queued','processing')
                AND j.payload->'_recovery'->>'classification'='recovering') AS recovering_items,
            COUNT(boi.id) FILTER (WHERE boi.status='failed'
                AND j.payload->'_recovery'->>'classification' IN ('manual','exhausted')) AS manual_intervention_items

        FROM zvpn.bulk_operations bo

        LEFT JOIN zvpn.bulk_operation_items boi
            ON boi.bulk_operation_id=bo.id

        LEFT JOIN zvpn.controller_jobs j ON j.id=boi.controller_job_id

        WHERE bo.id=%s

        GROUP BY bo.id
        """,
        (
            operation_id,
        ),
    )

    row = cursor.fetchone()

    if not row:
        raise BulkDeleteNotFound(
            "Bulk operation not found"
        )

    result = dict(row)

    result["active_items"] = (
        result["pending_items"]
        + result["queued_items"]
        + result["processing_items"]
    )

    result["terminal_items"] = (
        result["successful_items"]
        + result["failed_items"]
        + result["skipped_items"]
        + result["cancelled_items"]
    )

    total_items = (
        result["total_items"]
    )

    if total_items:
        result["progress_percent"] = round(
            (
                result["terminal_items"]
                * 100.0
            )
            / total_items,
            2,
        )
    else:
        result["progress_percent"] = 0.0

    result["recovery_counts"] = {
        "total": result["total_items"], "completed": result["successful_items"] + result["skipped_items"],
        "failed": result["failed_items"], "pending": result["active_items"] - result["recovering_items"],
        "recovering": result["recovering_items"], "manual_intervention": result["manual_intervention_items"],
    }
    return result


def queue_import_batch_delete(
    *,
    import_id,
    actor_console_user_id,
    source_ip=None,
):

    with get_connection() as connection:

        with connection.cursor() as cursor:
            lock_lifecycle(cursor, BulkDeleteConflict)

            # ------------------------------------------------------
            # Lock import batch.
            # ------------------------------------------------------

            cursor.execute(
                """
                SELECT
                    id,
                    original_filename,
                    total_rows,
                    valid_rows,
                    error_rows,
                    status,
                    created_at
                FROM zvpn.bulk_user_imports
                WHERE id=%s
                FOR UPDATE
                """,
                (
                    import_id,
                ),
            )

            bulk_import = cursor.fetchone()

            if not bulk_import:

                raise BulkDeleteNotFound(
                    "Bulk import not found"
                )


            # ------------------------------------------------------
            # Return existing active delete operation.
            # Prevent double-click from creating 500 more jobs.
            # ------------------------------------------------------

            cursor.execute(
                """
                SELECT id
                FROM zvpn.bulk_operations
                WHERE
                    source_type='import_batch'
                AND source_import_id=%s
                AND operation_type='delete'
                AND status IN (
                    'queued',
                    'processing'
                )
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (
                    import_id,
                ),
            )

            existing = cursor.fetchone()

            if existing:

                result = _operation_summary(
                    cursor,
                    existing["id"],
                )

                result["idempotent"] = True

                return result


            # ------------------------------------------------------
            # Exact objects created by this import.
            #
            # We deliberately use UUID relationships rather than
            # username matching.
            # ------------------------------------------------------

            cursor.execute(
                """
                SELECT
                    bir.id AS import_row_id,
                    bir.username,
                    bir.vpn_user_id,
                    bir.vpn_peer_id,
                    bir.ip_allocation_id,
                    bir.provisioning_status,

                    u.status AS user_status,
                    u.deleted_at AS user_deleted_at,

                    p.desired_state AS peer_desired_state,
                    p.deleted_at AS peer_deleted_at

                FROM zvpn.bulk_user_import_rows bir

                LEFT JOIN zvpn.vpn_users u
                    ON u.id=bir.vpn_user_id

                LEFT JOIN zvpn.vpn_peers p
                    ON p.id=bir.vpn_peer_id

                WHERE bir.import_id=%s
                AND bir.vpn_user_id IS NOT NULL

                ORDER BY bir.csv_row_number

                FOR UPDATE OF bir
                """,
                (
                    import_id,
                ),
            )

            rows = cursor.fetchall()

            if not rows:

                raise BulkDeleteConflict(
                    "This import batch has no created VPN users"
                )


            # ------------------------------------------------------
            # If all users are already deleted, do not create
            # another set of deprovision jobs.
            # ------------------------------------------------------

            if all(
                row["user_status"] == "deleted"
                for row in rows
            ):

                cursor.execute(
                    """
                    SELECT id
                    FROM zvpn.bulk_operations
                    WHERE
                        source_type='import_batch'
                    AND source_import_id=%s
                    AND operation_type='delete'
                    AND status IN (
                        'completed',
                        'partial_failed',
                        'failed'
                    )
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                    (
                        import_id,
                    ),
                )

                previous = cursor.fetchone()

                if previous:

                    result = _operation_summary(
                        cursor,
                        previous["id"],
                    )

                    result["idempotent"] = True

                    return result

                raise BulkDeleteConflict(
                    "All VPN users from this import "
                    "are already deleted"
                )


            # ------------------------------------------------------
            # Create operation master.
            # ------------------------------------------------------

            cursor.execute(
                """
                INSERT INTO zvpn.bulk_operations (
                    operation_type,
                    source_type,
                    source_import_id,
                    status,
                    total_items,
                    created_by
                )
                VALUES (
                    'delete',
                    'import_batch',
                    %s,
                    'queued',
                    %s,
                    %s
                )
                RETURNING id
                """,
                (
                    import_id,
                    len(rows),
                    actor_console_user_id,
                ),
            )

            operation_id = (
                cursor.fetchone()["id"]
            )


            # ------------------------------------------------------
            # One controller job per VPN user.
            #
            # Even already-deleted users may safely be reconciled
            # because remove_peer is idempotent.
            # ------------------------------------------------------

            for row in rows:

                cursor.execute(
                    """
                    INSERT INTO
                        zvpn.bulk_operation_items (
                            bulk_operation_id,
                            vpn_user_id,
                            vpn_peer_id,
                            username_snapshot,
                            status
                        )
                    VALUES (
                        %s,
                        %s,
                        %s,
                        %s,
                        'pending'
                    )
                    RETURNING id
                    """,
                    (
                        operation_id,
                        row["vpn_user_id"],
                        row["vpn_peer_id"],
                        row["username"],
                    ),
                )

                item_id = (
                    cursor.fetchone()["id"]
                )

                payload = {
                    "bulk_operation_id":
                        str(operation_id),

                    "bulk_operation_item_id":
                        str(item_id),

                    "source_import_id":
                        str(import_id),

                    "import_row_id":
                        str(
                            row["import_row_id"]
                        ),

                    "vpn_user_id":
                        str(
                            row["vpn_user_id"]
                        ),

                    "vpn_peer_id":
                        (
                            str(row["vpn_peer_id"])
                            if row["vpn_peer_id"]
                            else None
                        ),

                    "ip_allocation_id":
                        (
                            str(
                                row[
                                    "ip_allocation_id"
                                ]
                            )
                            if row[
                                "ip_allocation_id"
                            ]
                            else None
                        ),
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
                        'vpn_peer.deprovision',
                        'vpn_user',
                        %s,
                        %s::jsonb,
                        'pending'
                    )
                    RETURNING id
                    """,
                    (
                        row["vpn_user_id"],
                        json.dumps(payload),
                    ),
                )

                controller_job_id = (
                    cursor.fetchone()["id"]
                )

                cursor.execute(
                    """
                    UPDATE zvpn.bulk_operation_items
                    SET
                        controller_job_id=%s,
                        status='queued'
                    WHERE id=%s
                    """,
                    (
                        controller_job_id,
                        item_id,
                    ),
                )


                # --------------------------------------------------
                # Desired state changes immediately.
                #
                # This prevents new configuration operations while
                # asynchronous deprovision is pending.
                # --------------------------------------------------

                cursor.execute(
                    """
                    UPDATE zvpn.vpn_users
                    SET status='disabled'
                    WHERE id=%s
                    AND status <> 'deleted'
                    """,
                    (
                        row["vpn_user_id"],
                    ),
                )

                if row["vpn_peer_id"]:

                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_peers
                        SET desired_state='deleted'
                        WHERE id=%s
                        """,
                        (
                            row["vpn_peer_id"],
                        ),
                    )


            audit_event(
                cursor,

                actor_console_user_id=
                    actor_console_user_id,

                action=
                    "vpn_user.bulk_delete.queue",

                resource_type=
                    "bulk_operation",

                resource_id=
                    operation_id,

                source_ip=
                    source_ip,

                details={
                    "source_type":
                        "import_batch",

                    "import_id":
                        str(import_id),

                    "original_filename":
                        bulk_import[
                            "original_filename"
                        ],

                    "total_items":
                        len(rows),
                },
            )

            result = _operation_summary(
                cursor,
                operation_id,
            )

            result["idempotent"] = False

            return result


def get_bulk_operation(
    operation_id,
):

    with get_connection() as connection:

        with connection.cursor() as cursor:

            result = _operation_summary(
                cursor,
                operation_id,
            )

            cursor.execute(
                """
                SELECT
                    id,
                    vpn_user_id,
                    vpn_peer_id,
                    controller_job_id,
                    username_snapshot,
                    status,
                    error_message,
                    created_at,
                    started_at,
                    completed_at

                FROM zvpn.bulk_operation_items

                WHERE bulk_operation_id=%s

                ORDER BY
                    created_at,
                    username_snapshot
                """,
                (
                    operation_id,
                ),
            )

            result["items"] = [
                dict(row)
                for row in cursor.fetchall()
            ]

            return result



def retry_failed_delete_operation(
    *,
    operation_id,
    actor_console_user_id,
    source_ip=None,
):

    with get_connection() as connection:

        with connection.cursor() as cursor:
            lock_lifecycle(cursor, BulkDeleteConflict)

            # --------------------------------------------------
            # Lock the master operation.
            # --------------------------------------------------

            cursor.execute(
                """
                SELECT
                    id,
                    operation_type,
                    source_type,
                    source_import_id,
                    status,
                    total_items
                FROM zvpn.bulk_operations
                WHERE id=%s
                FOR UPDATE
                """,
                (
                    operation_id,
                ),
            )

            operation = cursor.fetchone()

            if not operation:
                raise BulkDeleteNotFound(
                    "Bulk operation not found"
                )

            if (
                operation["operation_type"]
                != "delete"
            ):
                raise BulkDeleteConflict(
                    "Only failed delete operations "
                    "can be manually retried"
                )

            if operation["status"] not in (
                "failed",
                "partial_failed",
            ):
                raise BulkDeleteConflict(
                    "Bulk delete operation is not "
                    "in a retryable terminal state"
                )


            # --------------------------------------------------
            # Lock failed items only.
            # --------------------------------------------------

            cursor.execute(
                """
                SELECT
                    id,
                    vpn_user_id,
                    vpn_peer_id,
                    controller_job_id,
                    username_snapshot,
                    status,
                    error_message
                FROM zvpn.bulk_operation_items
                WHERE bulk_operation_id=%s
                AND status='failed'
                ORDER BY
                    created_at,
                    username_snapshot
                FOR UPDATE
                """,
                (
                    operation_id,
                ),
            )

            failed_items = cursor.fetchall()

            if not failed_items:
                raise BulkDeleteConflict(
                    "Bulk delete operation has no "
                    "failed items to retry"
                )


            # --------------------------------------------------
            # Do not overlap another active bulk operation
            # targeting any failed VPN user.
            # --------------------------------------------------

            failed_user_ids = [
                row["vpn_user_id"]
                for row in failed_items
                if row["vpn_user_id"]
                is not None
            ]

            if (
                len(failed_user_ids)
                != len(failed_items)
            ):
                raise BulkDeleteConflict(
                    "One or more failed items do not "
                    "reference a VPN user"
                )

            cursor.execute(
                """
                SELECT DISTINCT
                    bo.id
                FROM zvpn.bulk_operations bo
                JOIN zvpn.bulk_operation_items boi
                    ON boi.bulk_operation_id=bo.id
                WHERE bo.id <> %s
                AND bo.status IN (
                    'queued',
                    'processing'
                )
                AND boi.vpn_user_id = ANY(
                    %s::uuid[]
                )
                LIMIT 1
                """,
                (
                    operation_id,
                    failed_user_ids,
                ),
            )

            overlapping = cursor.fetchone()

            if overlapping:
                raise BulkDeleteConflict(
                    "One or more failed VPN users "
                    "already belong to another "
                    "active bulk operation"
                )


            # --------------------------------------------------
            # Import-batch operations additionally have a
            # database uniqueness rule for active delete
            # operations against the same import.
            # --------------------------------------------------

            if (
                operation["source_type"]
                == "import_batch"
            ):

                cursor.execute(
                    """
                    SELECT id
                    FROM zvpn.bulk_operations
                    WHERE id <> %s
                    AND source_type='import_batch'
                    AND source_import_id=%s
                    AND operation_type='delete'
                    AND status IN (
                        'queued',
                        'processing'
                    )
                    LIMIT 1
                    """,
                    (
                        operation_id,
                        operation[
                            "source_import_id"
                        ],
                    ),
                )

                if cursor.fetchone():
                    raise BulkDeleteConflict(
                        "Another active delete "
                        "operation already exists "
                        "for this import batch"
                    )


            retried_items = 0

            # --------------------------------------------------
            # Each failed logical item receives a NEW controller
            # job. The previous failed job remains untouched as
            # historical evidence.
            # --------------------------------------------------

            for item in failed_items:

                previous_job_id = (
                    item["controller_job_id"]
                )

                if not previous_job_id:
                    raise BulkDeleteConflict(
                        "Failed bulk item does not "
                        "reference its failed "
                        "controller job"
                    )

                cursor.execute(
                    """
                    SELECT
                        id,
                        job_type,
                        resource_type,
                        resource_id,
                        payload,
                        status
                    FROM zvpn.controller_jobs
                    WHERE id=%s
                    """,
                    (
                        previous_job_id,
                    ),
                )

                previous_job = (
                    cursor.fetchone()
                )

                if not previous_job:
                    raise BulkDeleteConflict(
                        "Previous controller job "
                        "was not found"
                    )

                if (
                    previous_job["job_type"]
                    != "vpn_peer.deprovision"
                ):
                    raise BulkDeleteConflict(
                        "Failed item is not backed "
                        "by a deprovision job"
                    )

                if (
                    previous_job["status"]
                    != "failed"
                ):
                    raise BulkDeleteConflict(
                        "Previous controller job "
                        "is not in failed state"
                    )

                if (
                    str(
                        previous_job[
                            "resource_id"
                        ]
                    )
                    != str(
                        item["vpn_user_id"]
                    )
                ):
                    raise BulkDeleteConflict(
                        "Previous controller job "
                        "resource does not match "
                        "the failed VPN user"
                    )

                payload = dict(
                    previous_job["payload"]
                    or {}
                )

                if (
                    str(
                        payload.get(
                            "bulk_operation_id"
                        )
                    )
                    != str(operation_id)
                ):
                    raise BulkDeleteConflict(
                        "Previous controller job "
                        "does not belong to this "
                        "bulk operation"
                    )

                if (
                    str(
                        payload.get(
                            "bulk_operation_item_id"
                        )
                    )
                    != str(item["id"])
                ):
                    raise BulkDeleteConflict(
                        "Previous controller job "
                        "does not belong to the "
                        "failed bulk item"
                    )

                if (
                    str(
                        payload.get(
                            "vpn_user_id"
                        )
                    )
                    != str(
                        item["vpn_user_id"]
                    )
                ):
                    raise BulkDeleteConflict(
                        "Previous controller job "
                        "VPN user does not match "
                        "the failed bulk item"
                    )


                # ----------------------------------------------
                # Preserve the exact original deprovision
                # payload, adding only retry provenance.
                # ----------------------------------------------

                payload[
                    "manual_retry"
                ] = True

                payload[
                    "manual_retry_of_job_id"
                ] = str(
                    previous_job_id
                )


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
                        'vpn_peer.deprovision',
                        'vpn_user',
                        %s,
                        %s::jsonb,
                        'pending'
                    )
                    RETURNING id
                    """,
                    (
                        item["vpn_user_id"],
                        json.dumps(payload),
                    ),
                )

                new_job_id = (
                    cursor.fetchone()["id"]
                )


                # ----------------------------------------------
                # Point the logical item to its current job.
                # Previous controller job remains preserved.
                # ----------------------------------------------

                cursor.execute(
                    """
                    UPDATE zvpn.bulk_operation_items

                    SET
                        controller_job_id=%s,
                        status='queued',
                        error_message=NULL,
                        completed_at=NULL

                    WHERE id=%s
                    """,
                    (
                        new_job_id,
                        item["id"],
                    ),
                )

                retried_items += 1


            # --------------------------------------------------
            # Re-open the existing operation.
            # --------------------------------------------------

            cursor.execute(
                """
                UPDATE zvpn.bulk_operations

                SET
                    status='processing',
                    completed_at=NULL,
                    failure_reason=NULL,
                    started_at=
                        COALESCE(
                            started_at,
                            now()
                        )

                WHERE id=%s
                """,
                (
                    operation_id,
                ),
            )


            audit_event(
                cursor,

                actor_console_user_id=
                    actor_console_user_id,

                action=
                    "vpn_user.bulk_delete."
                    "retry_failed",

                resource_type=
                    "bulk_operation",

                resource_id=
                    operation_id,

                source_ip=
                    source_ip,

                details={
                    "source_type":
                        operation[
                            "source_type"
                        ],

                    "retried_items":
                        retried_items,

                    "previous_status":
                        operation[
                            "status"
                        ],
                },
            )


            result = _operation_summary(
                cursor,
                operation_id,
            )

            result["retried_items"] = (
                retried_items
            )

            return result


def list_import_batches():

    with get_connection() as connection:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT
                    bi.id,
                    bi.original_filename,
                    bi.total_rows,
                    bi.valid_rows,
                    bi.error_rows,
                    bi.status,
                    bi.created_at,
                    bi.completed_at,

                    COUNT(bir.vpn_user_id)
                        FILTER (
                            WHERE
                                bir.vpn_user_id
                                IS NOT NULL
                        )
                        AS created_users,

                    COUNT(bir.vpn_user_id)
                        FILTER (
                            WHERE
                                bir.vpn_user_id
                                IS NOT NULL
                            AND u.status='active'
                        )
                        AS active_users,

                    COUNT(bir.vpn_user_id)
                        FILTER (
                            WHERE
                                bir.vpn_user_id
                                IS NOT NULL
                            AND u.status='disabled'
                        )
                        AS disabled_users,

                    COUNT(bir.vpn_user_id)
                        FILTER (
                            WHERE
                                bir.vpn_user_id
                                IS NOT NULL
                            AND u.status='deleted'
                        )
                        AS deleted_users

                FROM zvpn.bulk_user_imports bi

                LEFT JOIN zvpn.bulk_user_import_rows bir
                    ON bir.import_id=bi.id

                LEFT JOIN zvpn.vpn_users u
                    ON u.id=bir.vpn_user_id

                GROUP BY bi.id

                ORDER BY bi.created_at DESC
                """
            )

            return [
                dict(row)
                for row
                in cursor.fetchall()
            ]
