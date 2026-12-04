from app.db import get_connection
from app.services.runtime_state import serialize_runtime
from app.services.live_metrics import serialize_metrics


VALID_STATUSES = {
    "active",
    "disabled",
}


def list_vpn_users(
    *,
    search=None,
    status=None,
    limit=50,
    offset=0,
):
    """
    Return current non-deleted VPN users for the
    administrative frontend.

    This service deliberately exposes management
    metadata only. It never returns:
    - WireGuard public/private key material
    - encrypted configuration content
    - credential nonces
    - controller payloads
    """

    search = (
        search.strip()
        if search
        else None
    )

    if status is not None:
        status = status.strip().lower()

        if status not in VALID_STATUSES:
            raise ValueError(
                "Invalid VPN user status"
            )

    limit = max(
        1,
        min(
            int(limit),
            100,
        ),
    )

    offset = max(
        0,
        int(offset),
    )

    where = [
        "u.deleted_at IS NULL",
        "u.status <> 'deleted'",
    ]

    params = []

    if status:
        where.append(
            "u.status = %s"
        )
        params.append(
            status
        )

    if search:
        pattern = (
            "%"
            + search
            + "%"
        )

        where.append(
            """
            (
                   u.username ILIKE %s
                OR COALESCE(
                       u.display_name,
                       ''
                   ) ILIKE %s
                OR COALESCE(
                       u.email_id,
                       ''
                   ) ILIKE %s
                OR COALESCE(
                       p.peer_name,
                       ''
                   ) ILIKE %s
                OR COALESCE(
                       host(ip.ip_address),
                       ''
                   ) ILIKE %s
                OR COALESCE(u.notes, '') ILIKE %s
            )
            """
        )

        params.extend(
            [
                pattern,
                pattern,
                pattern,
                pattern,
                pattern,
                pattern,
            ]
        )

    where_sql = (
        "\nAND ".join(
            where
        )
    )

    joins_sql = """
        LEFT JOIN LATERAL (
            SELECT
                peer.id,
                peer.peer_name,
                peer.desired_state,
                peer.credential_version,
                peer.config_delivery_status,
                peer.created_at,
                peer.updated_at,
                peer.disabled_at
            FROM zvpn.vpn_peers peer
            WHERE peer.vpn_user_id = u.id
              AND peer.deleted_at IS NULL
            ORDER BY
                peer.created_at DESC
            LIMIT 1
        ) p
          ON TRUE

        LEFT JOIN LATERAL (
            SELECT
                allocation.ip_address,
                allocation.allocation_type,
                allocation.status,
                allocation.allocated_at
            FROM zvpn.vpn_ip_allocations allocation
            WHERE allocation.peer_id = p.id
              AND allocation.status = 'active'
            ORDER BY
                allocation.allocated_at DESC
            LIMIT 1
        ) ip
          ON TRUE

        LEFT JOIN zvpn.peer_runtime_state r
          ON r.peer_id = p.id

        LEFT JOIN zvpn.peer_live_metrics m ON m.peer_id = p.id
        LEFT JOIN zvpn.ip_location_cache g ON g.ip = m.endpoint_ip

        LEFT JOIN LATERAL (
            SELECT
                credential.id,
                credential.credential_version,
                credential.expires_at,
                credential.delivered_at,
                credential.revoked_at,
                credential.created_at
            FROM zvpn.peer_one_time_credentials credential
            WHERE credential.peer_id = p.id
            ORDER BY
                credential.credential_version DESC,
                credential.created_at DESC
            LIMIT 1
        ) c
          ON TRUE
    """

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("SELECT now() AS server_time_utc")
        server_time = cursor.fetchone()["server_time_utc"]

        count_sql = f"""
            SELECT
                COUNT(*) AS total

            FROM zvpn.vpn_users u

            {joins_sql}

            WHERE
                {where_sql}
        """

        cursor.execute(
            count_sql,
            tuple(params),
        )

        total = int(
            cursor.fetchone()[
                "total"
            ]
            or 0
        )

        item_sql = f"""
            SELECT
                u.id::text
                    AS user_id,

                u.username,
                u.display_name,
                u.email_id,
                u.status
                    AS user_status,

                u.expires_at
                    AS user_expires_at,

                u.access_expired_at,
                u.access_expiry_quarterly,
                (SELECT status FROM zvpn.bulk_operations WHERE id=u.access_expiry_operation_id) AS expiry_operation_status,
                u.created_at,
                u.updated_at,

                p.id::text
                    AS peer_id,

                p.peer_name,
                p.desired_state,

                p.config_delivery_status,
                p.credential_version,

                host(
                    ip.ip_address
                ) AS vpn_ip,

                ip.allocation_type
                    AS ip_allocation_type,

                ip.status
                    AS ip_status,

                r.actual_state,
                r.sync_status,

                r.endpoint_ip::text
                    AS endpoint_ip,

                r.endpoint_port,

                r.latest_handshake_at,

                r.rx_bytes_total,
                r.tx_bytes_total,

                r.collected_at
                    AS runtime_collected_at,

                host(m.endpoint_ip) AS public_ip,
                m.endpoint_seen_at, m.sampled_at AS metrics_sampled_at,
                m.present AS metrics_present, m.rx_bytes_per_second, m.tx_bytes_per_second, m.counter_epoch,
                g.status AS geo_status, g.region AS geo_region, g.country AS geo_country,
                g.country_code AS geo_country_code, g.city AS geo_city,
                g.organization AS geo_organization, g.asn AS geo_asn,
                g.latitude AS geo_latitude, g.longitude AS geo_longitude,
                g.timezone AS geo_timezone, g.accuracy_km AS geo_accuracy_km,
                g.looked_up_at AS geo_looked_up_at,

                c.expires_at
                    AS credential_expires_at,

                c.delivered_at
                    AS credential_delivered_at,

                c.revoked_at
                    AS credential_revoked_at,

                CASE
                    WHEN c.id IS NOT NULL
                     AND c.delivered_at IS NULL
                     AND c.revoked_at IS NULL
                     AND c.expires_at > now()
                    THEN TRUE
                    ELSE FALSE
                END
                    AS config_download_available

            FROM zvpn.vpn_users u

            {joins_sql}

            WHERE
                {where_sql}

            ORDER BY
                ip.ip_address ASC NULLS LAST,
                lower(u.username),
                u.id

            LIMIT %s
            OFFSET %s
        """

        item_params = (
            params
            + [
                limit,
                offset,
            ]
        )

        cursor.execute(
            item_sql,
            tuple(
                item_params
            ),
        )

        items = []

        for row in cursor.fetchall():

            items.append(
                {
                    "id":
                        row["user_id"],

                    "username":
                        row["username"],

                    "display_name":
                        row["display_name"],

                    "email":
                        row["email_id"],

                    "status":
                        row["user_status"],

                    "expires_at":
                        row[
                            "user_expires_at"
                        ],

                    "access_expired_at": row["access_expired_at"],
                    "access_expiry_quarterly": row["access_expiry_quarterly"],
                    "expiry_operation_status": row["expiry_operation_status"],
                    "created_at":
                        row["created_at"],

                    "updated_at":
                        row["updated_at"],

                    "peer": {
                        "id":
                            row["peer_id"],

                        "name":
                            row["peer_name"],

                        "desired_state":
                            row[
                                "desired_state"
                            ],

                        "config_delivery_status":
                            row[
                                "config_delivery_status"
                            ],

                        "credential_version":
                            row[
                                "credential_version"
                            ],
                    },

                    "ip": {
                        "address":
                            row["vpn_ip"],

                        "allocation_type":
                            row[
                                "ip_allocation_type"
                            ],

                        "status":
                            row[
                                "ip_status"
                            ],
                    },

                    "runtime": serialize_runtime(row, server_time),

                    "live_metrics": serialize_metrics(row, server_time),

                    "config": {
                        "download_available":
                            row[
                                "config_download_available"
                            ],

                        "expires_at":
                            row[
                                "credential_expires_at"
                            ],

                        "delivered_at":
                            row[
                                "credential_delivered_at"
                            ],

                        "revoked_at":
                            row[
                                "credential_revoked_at"
                            ],
                    },
                }
            )

        return {
            "server_time_utc":
                server_time.isoformat(),

            "items":
                items,

            "pagination": {
                "total":
                    total,

                "limit":
                    limit,

                "offset":
                    offset,

                "returned":
                    len(items),

                "has_more":
                    (
                        offset
                        + len(items)
                        < total
                    ),
            },
        }

    finally:
        connection.close()
