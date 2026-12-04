from datetime import (
    datetime,
    timezone,
)

from app.db import get_connection
from app.services.runtime_state import (
    FRESH_RUNTIME_SQL, RUNTIME_STALE_AFTER_SECONDS,
)


def get_dashboard_summary():
    """
    Return read-only Dashboard KPI data.

    Connected Now deliberately remains unavailable until
    current peer runtime telemetry and connection semantics
    are available. It must never silently report zero when
    telemetry is missing.
    """

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                COUNT(*) FILTER (
                    WHERE deleted_at IS NULL
                      AND status <> 'deleted'
                ) AS total_vpn_users,

                COUNT(*) FILTER (
                    WHERE deleted_at IS NULL
                      AND status = 'disabled'
                ) AS disabled_users

            FROM zvpn.vpn_users
            """
        )

        user_counts = cursor.fetchone()

        cursor.execute(
            """
            SELECT
                COUNT(*) AS configs_awaiting_download

            FROM zvpn.vpn_users u

            JOIN zvpn.vpn_peers p
              ON p.vpn_user_id = u.id
             AND p.deleted_at IS NULL

            JOIN LATERAL (
                SELECT
                    c.id,
                    c.expires_at,
                    c.delivered_at,
                    c.revoked_at

                FROM zvpn.peer_one_time_credentials c

                WHERE c.peer_id = p.id

                ORDER BY
                    c.credential_version DESC,
                    c.created_at DESC

                LIMIT 1
            ) c
              ON TRUE

            WHERE u.deleted_at IS NULL
              AND u.status <> 'deleted'

              AND c.delivered_at IS NULL
              AND c.revoked_at IS NULL

              AND (
                    c.expires_at IS NULL
                 OR c.expires_at > now()
              )
            """
        )

        config_counts = cursor.fetchone()

        cursor.execute(
            f"""
            SELECT
                COUNT(*) AS current_peers,

                COUNT(*) FILTER (WHERE freshness.available)
                    AS peers_with_runtime,

                COUNT(*) FILTER (
                    WHERE NOT freshness.available
                ) AS peers_without_runtime,

                COUNT(*) FILTER (
                    WHERE r.actual_state IN ('present', 'missing', 'disabled')
                      AND NOT freshness.available
                ) AS peers_with_stale_runtime,

                COUNT(*) FILTER (
                    WHERE r.peer_id IS NULL OR r.actual_state = 'unknown'
                ) AS peers_never_collected,

                MAX(r.collected_at)
                    AS newest_runtime_collection,

                MAX(r.latest_handshake_at)
                    AS newest_handshake

            FROM zvpn.vpn_users u

            JOIN zvpn.vpn_peers p
              ON p.vpn_user_id = u.id
             AND p.deleted_at IS NULL

            LEFT JOIN zvpn.peer_runtime_state r
              ON r.peer_id = p.id

            LEFT JOIN LATERAL (
                SELECT ({FRESH_RUNTIME_SQL}) AS available
            ) freshness ON TRUE

            WHERE u.deleted_at IS NULL
              AND u.status <> 'deleted'
            """,
            (RUNTIME_STALE_AFTER_SECONDS,),
        )

        runtime = cursor.fetchone()

        current_peers = int(
            runtime["current_peers"]
            or 0
        )

        peers_with_runtime = int(
            runtime["peers_with_runtime"]
            or 0
        )

        peers_without_runtime = int(
            runtime["peers_without_runtime"]
            or 0
        )

        if current_peers == 0:
            connected_available = True
            connected_now = 0
            connected_reason = (
                "no_current_peers"
            )

        elif peers_with_runtime == 0:
            connected_available = False
            connected_now = None
            connected_reason = (
                "runtime_telemetry_not_collected"
                if runtime["peers_never_collected"] == current_peers
                else "runtime_telemetry_stale"
            )

        elif peers_with_runtime < current_peers:
            connected_available = False
            connected_now = None
            connected_reason = (
                "runtime_telemetry_incomplete"
            )

        else:
            connected_available = False
            connected_now = None
            connected_reason = (
                "connected_state_semantics_pending"
            )

        return {
            "server_time_utc": (
                datetime.now(
                    timezone.utc
                ).isoformat()
            ),

            "kpis": {
                "total_vpn_users": int(
                    user_counts[
                        "total_vpn_users"
                    ]
                    or 0
                ),

                "disabled_users": int(
                    user_counts[
                        "disabled_users"
                    ]
                    or 0
                ),

                "configs_awaiting_download":
                    int(
                        config_counts[
                            "configs_awaiting_download"
                        ]
                        or 0
                    ),

                "connected_now":
                    connected_now,
            },

            "connected_now_availability": {
                "available":
                    connected_available,

                "reason":
                    connected_reason,

                "current_peers":
                    current_peers,

                "peers_with_runtime":
                    peers_with_runtime,

                "peers_without_runtime":
                    peers_without_runtime,

                "peers_with_stale_runtime": runtime["peers_with_stale_runtime"],
                "peers_never_collected": runtime["peers_never_collected"],
                "stale_after_seconds": RUNTIME_STALE_AFTER_SECONDS,

                "newest_runtime_collection":
                    runtime[
                        "newest_runtime_collection"
                    ],

                "newest_handshake":
                    runtime[
                        "newest_handshake"
                    ],
            },
        }

    finally:
        connection.close()
