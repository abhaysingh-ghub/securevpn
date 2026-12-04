from datetime import (
    datetime,
    timezone,
)

from app.db import get_connection


def activity_result(action, result, operation_status):
    if result in ("failure", "denied"):
        return "failure"
    queued = action.endswith((".queue", ".queued", ".retry_failed"))
    if operation_status:
        if operation_status in ("completed", "success"):
            return "success"
        if operation_status in ("failed", "partial_failed", "cancelled"):
            return "failure"
        return "pending"
    return "unknown" if queued else result


ACTION_TITLES = {
    "auth.login":
        "Administrator signed in",

    "auth.logout":
        "Administrator signed out",

    "auth.password.change":
        "Administrator password changed",

    "authorization.denied":
        "Authorization denied",

    "vpn_user.bulk_delete.queue":
        "Bulk VPN user deletion queued",

    "vpn_user.bulk_delete.retry_failed":
        "Failed bulk deletion items retried",

    "vpn_user.bulk_enable.queue":
        "Bulk VPN users enable queued",

    "vpn_user.bulk_disable.queue":
        "Bulk VPN users disable queued",

    "vpn_user.bulk_config_download":
        "Bulk VPN configurations downloaded",

    "vpn_user.selected_config_download":
        "Selected VPN configurations downloaded",

    "console_user.create":
        "Console user created",

    "console_user.update":
        "Console user updated",

    "console_user.password.reset":
        "Console user password reset",

    "console_session.revoke":
        "Console session revoked",

    "role.create":
        "Role created",

    "role.permissions.replace":
        "Role permissions updated",
}


def _activity_category(
    action,
):
    if action.startswith("auth."):
        return "authentication"

    if action.startswith(
        "authorization."
    ):
        return "security"

    if action.startswith(
        "vpn_user."
    ):
        return "vpn"

    return "administration"


def _activity_title(
    action,
):
    known = ACTION_TITLES.get(
        action
    )

    if known:
        return known

    return (
        action
        .replace(".", " ")
        .replace("_", " ")
        .strip()
        .title()
    )


def get_recent_activity(
    *,
    limit=8,
):
    """
    Return a sanitized Dashboard activity feed.

    Deliberately excluded from this response:
    - old_values
    - new_values
    - details
    - request_id
    - resource_id
    - controller job payloads
    - controller error messages
    """

    safe_limit = max(
        1,
        min(
            int(limit),
            20,
        ),
    )

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                ae.id::text AS id,

                COALESCE(
                    cu.username,
                    NULLIF(
                        ae.actor_type,
                        ''
                    ),
                    'system'
                ) AS actor,

                ae.action,
                ae.result,
                COALESCE(bo.status, cj.status) AS operation_status,

                CASE
                    WHEN ae.source_ip IS NULL
                    THEN NULL
                    ELSE host(
                        ae.source_ip
                    )
                END AS source_ip,

                ae.created_at

            FROM zvpn.audit_events ae

            LEFT JOIN zvpn.console_users cu
              ON cu.id =
                 ae.actor_console_user_id

            LEFT JOIN zvpn.bulk_operations bo
              ON ae.resource_type='bulk_operation' AND bo.id=ae.resource_id
            LEFT JOIN zvpn.controller_jobs cj
              ON cj.id::text = COALESCE(ae.details->>'job_id',
                 CASE WHEN ae.resource_type='controller_job' THEN ae.resource_id::text END)

            WHERE (
                   ae.action LIKE %s
                OR ae.action LIKE %s
                OR ae.action LIKE %s
                OR ae.action LIKE %s
                OR ae.action LIKE %s
                OR ae.action LIKE %s
            )

              AND ae.action NOT LIKE %s
              AND (ae.actor_console_user_id IS NOT NULL OR ae.actor_type='console')

            ORDER BY
                (
                    ae.created_at
                    > now() + interval '5 minutes'
                ) ASC,
                ae.created_at DESC
            LIMIT %s
            """,
            (
                "auth.%",
                "authorization.%",
                "vpn_user.%",
                "console_user.%",
                "console_session.%",
                "role.%",
                "phase%",
                safe_limit,
            ),
        )

        items = []

        for row in cursor.fetchall():
            items.append(
                {
                    "id":
                        row["id"],

                    "category":
                        _activity_category(
                            row["action"]
                        ),

                    "action":
                        row["action"],

                    "title":
                        _activity_title(row["action"]).replace(" queued", "").replace(" Queued", ""),

                    "actor":
                        row["actor"],

                    "result":
                        activity_result(row["action"], row["result"], row["operation_status"]),

                    "source_ip":
                        row["source_ip"],

                    "created_at":
                        row["created_at"],
                }
            )

        return {
            "server_time_utc":
                datetime.now(
                    timezone.utc
                ).isoformat(),

            "items":
                items,
        }

    finally:
        connection.close()
