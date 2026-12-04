from app.services.job_lock import lock_lifecycle

import hashlib
import json

from app.db import get_connection
from app.core.config import settings

from app.services.admin_common import (
    audit_event,
)


SUPPORTED_ACTIONS = (
    "delete",
    "disable",
    "enable",
)


MAX_SELECTED_USERS = settings.max_bulk_users


class BulkSelectedError(Exception):
    pass


class BulkSelectedNotFound(
    BulkSelectedError
):
    pass


class BulkSelectedConflict(
    BulkSelectedError
):
    pass


class BulkSelectedValidation(
    BulkSelectedError
):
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
        raise BulkSelectedNotFound(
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


def _normalize_user_ids(
    vpn_user_ids,
):

    values = [
        str(value)
        for value in vpn_user_ids
    ]

    if not values:
        raise BulkSelectedValidation(
            "At least one VPN user must be selected"
        )

    if len(values) > MAX_SELECTED_USERS:
        raise BulkSelectedValidation(
            f"A maximum of {MAX_SELECTED_USERS} VPN users "
            "can be selected at one time"
        )

    if len(set(values)) != len(values):
        raise BulkSelectedValidation(
            "Duplicate VPN user IDs are not allowed"
        )

    return sorted(values)


def _selection_digest(
    action,
    vpn_user_ids,
):

    canonical = (
        action
        + ":"
        + ",".join(
            vpn_user_ids
        )
    )

    return hashlib.sha256(
        canonical.encode(
            "utf-8"
        )
    ).hexdigest()


def queue_selected_users_operation(
    *,
    action,
    vpn_user_ids,
    actor_console_user_id,
    source_ip=None,
    expected_expiry=None,
):

    if action not in SUPPORTED_ACTIONS:
        raise BulkSelectedValidation(
            "Unsupported bulk operation"
        )

    user_ids = _normalize_user_ids(
        vpn_user_ids
    )

    selection_digest = (
        _selection_digest(
            action,
            user_ids,
        )
    )

    with get_connection() as connection:

        with connection.cursor() as cursor:
            lock_lifecycle(cursor, BulkSelectedConflict)

            # ------------------------------------------------------
            # Lock selected users in deterministic order.
            # ------------------------------------------------------

            cursor.execute(
                """
                SELECT
                    id,
                    username,
                    status,
                    deleted_at

                FROM zvpn.vpn_users

                WHERE id = ANY(
                    %s::uuid[]
                )

                ORDER BY id

                FOR UPDATE
                """,
                (
                    user_ids,
                ),
            )

            users = cursor.fetchall()
            if expected_expiry is not None:
                from app.services.access_expiry import check_expected_expiry
                if action != "disable": raise BulkSelectedConflict("Expiry only disables users")
                check_expected_expiry(cursor, user_ids, expected_expiry)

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
                raise BulkSelectedNotFound(
                    "One or more selected VPN users "
                    "were not found: "
                    + ", ".join(
                        missing_ids
                    )
                )

            user_by_id = {
                str(row["id"]):
                    row
                for row in users
            }


            # ------------------------------------------------------
            # Protect users from overlapping active operations.
            #
            # Exact same active selected-user request is returned
            # idempotently.
            # ------------------------------------------------------

            cursor.execute(
                """
                SELECT DISTINCT
                    bo.id,
                    bo.operation_type,
                    bo.source_type,
                    bo.status

                FROM zvpn.bulk_operations bo

                JOIN zvpn.bulk_operation_items boi
                    ON boi.bulk_operation_id=bo.id

                WHERE bo.status IN (
                    'queued',
                    'processing'
                )

                AND boi.vpn_user_id = ANY(
                    %s::uuid[]
                )

                ORDER BY bo.id
                """,
                (
                    user_ids,
                ),
            )

            active_operations = (
                cursor.fetchall()
            )

            if active_operations:

                if len(active_operations) == 1:

                    existing = (
                        active_operations[0]
                    )

                    if (
                        existing["source_type"]
                        == "selected_users"
                        and
                        existing["operation_type"]
                        == action
                    ):

                        cursor.execute(
                            """
                            SELECT
                                vpn_user_id

                            FROM zvpn.bulk_operation_items

                            WHERE
                                bulk_operation_id=%s

                            AND
                                vpn_user_id IS NOT NULL
                            """,
                            (
                                existing["id"],
                            ),
                        )

                        existing_ids = {
                            str(
                                row["vpn_user_id"]
                            )
                            for row
                            in cursor.fetchall()
                        }

                        if (
                            existing_ids
                            == set(user_ids)
                        ):

                            result = (
                                _operation_summary(
                                    cursor,
                                    existing["id"],
                                )
                            )

                            result[
                                "idempotent"
                            ] = True

                            result[
                                "selection_digest"
                            ] = selection_digest

                            return result

                raise BulkSelectedConflict(
                    "One or more selected VPN users "
                    "already belong to an active "
                    "bulk operation"
                )


            # ------------------------------------------------------
            # Validate basic user lifecycle.
            # ------------------------------------------------------

            for user_id in user_ids:

                user = user_by_id[
                    user_id
                ]

                is_deleted = (
                    user["status"]
                    == "deleted"
                    or
                    user["deleted_at"]
                    is not None
                )

                if (
                    action in (
                        "disable",
                        "enable",
                    )
                    and is_deleted
                ):
                    raise BulkSelectedConflict(
                        "Deleted VPN user cannot be "
                        f"{action}d: "
                        f"{user['username']}"
                    )

                if (
                    action in (
                        "disable",
                        "enable",
                    )
                    and user["status"]
                    not in (
                        "active",
                        "disabled",
                    )
                ):
                    raise BulkSelectedConflict(
                        "VPN user is not in a state "
                        f"that can be {action}d: "
                        f"{user['username']} "
                        f"({user['status']})"
                    )


            # ------------------------------------------------------
            # Lock every non-deleted peer.
            # ------------------------------------------------------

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

                WHERE vpn_user_id = ANY(
                    %s::uuid[]
                )

                AND deleted_at IS NULL

                ORDER BY
                    vpn_user_id,
                    id

                FOR UPDATE
                """,
                (
                    user_ids,
                ),
            )

            peer_rows = cursor.fetchall()

            peers_by_user = {}

            for peer in peer_rows:

                key = str(
                    peer["vpn_user_id"]
                )

                peers_by_user.setdefault(
                    key,
                    [],
                ).append(
                    peer
                )


            # ------------------------------------------------------
            # Current controller lifecycle supports exactly one
            # non-deleted peer per actionable selected user.
            # ------------------------------------------------------

            actionable_users = []

            actionable_peer_ids = []

            skipped_deleted_users = []

            for user_id in user_ids:

                user = user_by_id[
                    user_id
                ]

                peers = peers_by_user.get(
                    user_id,
                    [],
                )

                is_deleted = (
                    user["status"]
                    == "deleted"
                    or
                    user["deleted_at"]
                    is not None
                )

                if (
                    action == "delete"
                    and is_deleted
                    and len(peers) == 0
                ):
                    skipped_deleted_users.append(
                        user_id
                    )
                    continue

                if len(peers) != 1:
                    raise BulkSelectedConflict(
                        "Selected VPN user must have "
                        "exactly one non-deleted peer: "
                        f"{user['username']}"
                    )

                peer = peers[0]

                if (
                    action in (
                        "disable",
                        "enable",
                    )
                    and peer["desired_state"]
                    == "deleted"
                ):
                    raise BulkSelectedConflict(
                        "Peer is already marked for "
                        "deletion: "
                        f"{user['username']}"
                    )

                if (
                    action == "enable"
                    and peer[
                        "config_delivery_status"
                    ]
                    == "revoked"
                ):
                    raise BulkSelectedConflict(
                        "Revoked peer cannot be enabled: "
                        f"{user['username']}"
                    )

                actionable_users.append(
                    user_id
                )

                actionable_peer_ids.append(
                    str(peer["id"])
                )


            # ------------------------------------------------------
            # Lock exact active IP allocation.
            #
            # Disable/enable preserve it.
            # Delete releases it only during controller finalization.
            # ------------------------------------------------------

            allocations_by_peer = {}

            if actionable_peer_ids:

                cursor.execute(
                    """
                    SELECT
                        id,
                        peer_id,
                        host(ip_address)
                            AS vpn_ip,
                        allocation_type,
                        status

                    FROM zvpn.vpn_ip_allocations

                    WHERE peer_id = ANY(
                        %s::uuid[]
                    )

                    AND status='active'

                    ORDER BY
                        peer_id,
                        id

                    FOR UPDATE
                    """,
                    (
                        actionable_peer_ids,
                    ),
                )

                allocation_rows = (
                    cursor.fetchall()
                )

                for allocation in allocation_rows:

                    key = str(
                        allocation["peer_id"]
                    )

                    allocations_by_peer.setdefault(
                        key,
                        [],
                    ).append(
                        allocation
                    )


            for user_id in actionable_users:

                user = user_by_id[
                    user_id
                ]

                peer = peers_by_user[
                    user_id
                ][0]

                allocations = (
                    allocations_by_peer.get(
                        str(peer["id"]),
                        [],
                    )
                )

                if len(allocations) != 1:
                    raise BulkSelectedConflict(
                        "Selected VPN peer must have "
                        "exactly one active VPN IP "
                        "allocation: "
                        f"{user['username']}"
                    )

                if (
                    allocations[0][
                        "allocation_type"
                    ]
                    != "assigned"
                ):
                    raise BulkSelectedConflict(
                        "Selected VPN peer does not "
                        "have an assigned VPN IP: "
                        f"{user['username']}"
                    )


            # ------------------------------------------------------
            # Create master operation.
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
                    %s,
                    'selected_users',
                    NULL,
                    'queued',
                    %s,
                    %s
                )
                RETURNING id
                """,
                (
                    action,
                    len(user_ids),
                    actor_console_user_id,
                ),
            )

            operation_id = (
                cursor.fetchone()["id"]
            )

            queued_items = 0
            skipped_items = 0


            # ------------------------------------------------------
            # Create one operation item per selected user.
            # ------------------------------------------------------

            for user_id in user_ids:

                user = user_by_id[
                    user_id
                ]

                if (
                    user_id
                    in skipped_deleted_users
                ):

                    cursor.execute(
                        """
                        INSERT INTO
                            zvpn.bulk_operation_items (
                                bulk_operation_id,
                                vpn_user_id,
                                vpn_peer_id,
                                username_snapshot,
                                status,
                                started_at,
                                completed_at
                            )
                        VALUES (
                            %s,
                            %s,
                            NULL,
                            %s,
                            'skipped',
                            now(),
                            now()
                        )
                        """,
                        (
                            operation_id,
                            user["id"],
                            user["username"],
                        ),
                    )

                    skipped_items += 1

                    continue


                peer = peers_by_user[
                    user_id
                ][0]

                allocation = (
                    allocations_by_peer[
                        str(peer["id"])
                    ][0]
                )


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
                        user["id"],
                        peer["id"],
                        user["username"],
                    ),
                )

                item_id = (
                    cursor.fetchone()["id"]
                )


                if action == "delete":
                    job_type = (
                        "vpn_peer.deprovision"
                    )

                elif action == "disable":
                    job_type = (
                        "vpn_peer.disable"
                    )

                else:
                    job_type = (
                        "vpn_peer.enable"
                    )


                payload = {
                    "bulk_operation_id":
                        str(operation_id),

                    "bulk_operation_item_id":
                        str(item_id),

                    "source_type":
                        "selected_users",

                    "operation_type":
                        action,

                    "vpn_user_id":
                        str(user["id"]),

                    "vpn_peer_id":
                        str(peer["id"]),

                    "ip_allocation_id":
                        str(allocation["id"]),

                    "vpn_ip":
                        allocation["vpn_ip"],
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
                        %s,
                        'vpn_user',
                        %s,
                        %s::jsonb,
                        'pending'
                    )
                    RETURNING id
                    """,
                    (
                        job_type,
                        user["id"],
                        json.dumps(
                            payload
                        ),
                    ),
                )

                controller_job_id = (
                    cursor.fetchone()["id"]
                )


                cursor.execute(
                    """
                    UPDATE
                        zvpn.bulk_operation_items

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


                # ----------------------------------------------
                # Record desired state immediately.
                #
                # User is disabled immediately for destructive
                # or disable operations.
                #
                # Enable keeps the user disabled until the
                # controller verifies the peer was restored.
                # ----------------------------------------------

                if action == "delete":

                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_users

                        SET status='disabled'

                        WHERE id=%s

                        AND status <> 'deleted'
                        """,
                        (
                            user["id"],
                        ),
                    )

                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_peers

                        SET desired_state='deleted'

                        WHERE id=%s
                        """,
                        (
                            peer["id"],
                        ),
                    )


                elif action == "disable":

                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_users

                        SET status='disabled'

                        WHERE id=%s

                        AND status <> 'deleted'
                        """,
                        (
                            user["id"],
                        ),
                    )

                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_peers

                        SET desired_state='disabled'

                        WHERE id=%s
                        """,
                        (
                            peer["id"],
                        ),
                    )


                else:

                    cursor.execute(
                        """
                        UPDATE zvpn.vpn_peers

                        SET desired_state='enabled'

                        WHERE id=%s

                        AND deleted_at IS NULL
                        """,
                        (
                            peer["id"],
                        ),
                    )


                queued_items += 1


            # ------------------------------------------------------
            # A delete request may contain only users that were
            # already fully deleted. Such an operation is terminal
            # without creating controller jobs.
            # ------------------------------------------------------

            if queued_items == 0:

                cursor.execute(
                    """
                    UPDATE zvpn.bulk_operations

                    SET
                        status='completed',
                        started_at=
                            COALESCE(
                                started_at,
                                now()
                            ),
                        completed_at=
                            COALESCE(
                                completed_at,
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
                    f"vpn_user.bulk_{action}.queue",

                resource_type=
                    "bulk_operation",

                resource_id=
                    operation_id,

                source_ip=
                    source_ip,

                details={
                    "source_type":
                        "selected_users",

                    "operation_type":
                        action,

                    "selected_users":
                        len(user_ids),

                    "queued_items":
                        queued_items,

                    "skipped_items":
                        skipped_items,

                    "selection_digest":
                        selection_digest,
                },
            )


            result = _operation_summary(
                cursor,
                operation_id,
            )

            if expected_expiry is not None:
                cursor.execute("""UPDATE zvpn.vpn_users SET access_expiry_operation_id=%s
                    WHERE id=%s AND expires_at=%s""",(operation_id,user_ids[0],expected_expiry))
                audit_event(cursor,actor_console_user_id=actor_console_user_id,
                    action='vpn_user.access_expiry.queued',resource_type='vpn_user',resource_id=user_ids[0],
                    details={'operation_id':str(operation_id),'expires_at':expected_expiry.isoformat()})
            elif action == 'enable':
                # A consumed deadline must not immediately disable a manually re-enabled user.
                cursor.execute("""UPDATE zvpn.vpn_users SET expires_at=NULL,access_expired_at=NULL,
                    access_expiry_operation_id=NULL,access_expiry_actor_id=NULL
                    WHERE id=ANY(%s::uuid[]) AND (expires_at<=clock_timestamp() OR access_expired_at IS NOT NULL)""",(user_ids,))
            result["idempotent"] = False

            result[
                "selection_digest"
            ] = selection_digest

            return result
