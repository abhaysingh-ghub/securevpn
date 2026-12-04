from app.services.job_lock import lock_lifecycle
from app.services.admin_common import audit_event
from app.services.mail_jobs import ensure_mail_ready
from app.services.mail_transport import mailbox

from psycopg.types.json import Jsonb

from app.db import get_connection


class RegenerationError(Exception):
    pass


class RegenerationNotFound(RegenerationError):
    pass


class RegenerationConflict(RegenerationError):
    pass


def queue_config_regeneration(
    username: str,
    *,
    mail=None,
):

    username = username.strip()

    if not username:

        raise RegenerationNotFound(
            "VPN user was not found"
        )

    with get_connection() as connection:

        with connection.transaction():

            with connection.cursor() as cursor:
                lock_lifecycle(cursor, RegenerationConflict)

                # ------------------------------------------------
                # Lock the active peer so two simultaneous
                # regeneration requests cannot create two jobs.
                # ------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        u.id AS vpn_user_id,
                        u.username,
                        u.email_id,
                        u.status AS user_status,

                        p.id AS peer_id,
                        p.public_key,
                        p.desired_state,
                        p.credential_version,
                        p.config_delivery_status,

                        a.id AS ip_allocation_id,
                        host(a.ip_address) AS vpn_ip,
                        a.status AS allocation_status

                    FROM
                        zvpn.vpn_users u

                    JOIN
                        zvpn.vpn_peers p
                    ON
                        p.vpn_user_id = u.id

                    AND
                        p.deleted_at IS NULL

                    JOIN
                        zvpn.vpn_ip_allocations a
                    ON
                        a.peer_id = p.id

                    AND
                        a.status = 'active'

                    WHERE
                        lower(u.username) =
                            lower(%s)

                    AND
                        u.deleted_at IS NULL

                    ORDER BY
                        p.created_at DESC

                    LIMIT 1

                    FOR UPDATE OF u,p
                    """,
                    (
                        username,
                    ),
                )

                peer = cursor.fetchone()

                if not peer:

                    raise RegenerationNotFound(
                        "VPN user or active VPN peer "
                        "was not found"
                    )

                if mail:
                    replay = cursor.execute("""SELECT m.id,m.creation_job_id,m.vpn_user_id,m.peer_id,
                        m.recipient,m.credential_version,j.job_type
                        FROM zvpn.mail_delivery_jobs m LEFT JOIN zvpn.controller_jobs j ON j.id=m.creation_job_id
                        WHERE m.actor_id=%s AND m.request_id=%s ORDER BY m.id""",
                        (mail['actor'], mail['request_id'])).fetchall()
                    if replay:
                        prior = replay[0]
                        if (len(replay) != 1 or prior['job_type'] != 'vpn_peer.regenerate'
                                or prior['vpn_user_id'] != peer['vpn_user_id'] or prior['peer_id'] != peer['peer_id']
                                or prior['recipient'] != mail['recipient']
                                or prior['credential_version'] != mail['version'] + 1):
                            raise RegenerationConflict('Idempotency-Key was already used for a different request')
                        return {'job_id':str(prior['creation_job_id']), 'mail_job_id':str(prior['id']), 'idempotent':True}
                    if peer['email_id'] != mail['recipient']:
                        raise RegenerationConflict('The registered email changed. Refresh and confirm the new address.')
                    if peer['credential_version'] != mail['version']:
                        raise RegenerationConflict('The configuration changed. Refresh before confirming a new rotation.')
                    mailbox(peer['email_id'])
                    ensure_mail_ready()

                if (
                    peer["user_status"]
                    != "active"
                ):

                    raise RegenerationConflict(
                        "VPN user is not active"
                    )

                if (
                    peer["desired_state"]
                    != "enabled"
                ):

                    raise RegenerationConflict(
                        "VPN peer is not enabled"
                    )

                if (
                    peer["allocation_status"]
                    != "active"
                ):

                    raise RegenerationConflict(
                        "VPN IP allocation is not active"
                    )

                # ------------------------------------------------
                # Idempotency:
                #
                # If a regeneration job already exists and is
                # pending/running, return that same job.
                # ------------------------------------------------

                cursor.execute(
                    """
                    SELECT
                        id,
                        status,
                        attempts,
                        max_attempts,
                        created_at

                    FROM
                        zvpn.controller_jobs

                    WHERE
                        job_type =
                            'vpn_peer.regenerate'

                    AND
                        resource_type =
                            'vpn_peer'

                    AND
                        resource_id = %s

                    AND
                        status IN (
                            'pending',
                            'running'
                        )

                    ORDER BY
                        created_at DESC

                    LIMIT 1
                    """,
                    (
                        peer["peer_id"],
                    ),
                )

                existing_job = (
                    cursor.fetchone()
                )

                if existing_job:
                    if mail:
                        raise RegenerationConflict('A regeneration is already in progress. Check its status before continuing.')

                    return {
                        "job_id":
                            str(
                                existing_job[
                                    "id"
                                ]
                            ),

                        "username":
                            peer["username"],

                        "peer_id":
                            str(
                                peer[
                                    "peer_id"
                                ]
                            ),

                        "vpn_ip":
                            peer["vpn_ip"],

                        "current_credential_version":
                            peer[
                                "credential_version"
                            ],

                        "target_credential_version":
                            (
                                peer[
                                    "credential_version"
                                ]
                                + 1
                            ),

                        "status":
                            existing_job[
                                "status"
                            ],

                        "idempotent":
                            True,
                    }

                # ------------------------------------------------
                # Queue regeneration.
                #
                # Never put private keys or plaintext config into
                # the job payload.
                # ------------------------------------------------

                existing_mail = cursor.execute("""SELECT 1 FROM zvpn.mail_delivery_jobs
                    WHERE vpn_user_id=%s AND status IN ('waiting_provisioning','queued','sending','needs_review')
                    AND (peer_id IS NULL OR (peer_id=%s AND credential_version BETWEEN %s AND %s))
                    LIMIT 1""", (peer['vpn_user_id'], peer['peer_id'], peer['credential_version'],
                                 peer['credential_version']+1)).fetchone()
                if existing_mail:
                    raise RegenerationConflict('A configuration delivery is pending or needs review. Check mail status first.')
                if mail and cursor.execute("""SELECT 1 FROM zvpn.bulk_csv_rows r
                    JOIN zvpn.bulk_csv_batches b ON r.batch_id=b.id
                    WHERE r.user_id=%s AND b.action='delete' AND b.status IN ('queued','processing') LIMIT 1""",
                    (peer['vpn_user_id'],)).fetchone():
                    raise RegenerationConflict('This user is queued for deletion.')

                payload = {

                    "expected_credential_version":
                        peer[
                            "credential_version"
                        ],

                    "requested_username":
                        peer[
                            "username"
                        ],

                    "vpn_ip":
                        peer[
                            "vpn_ip"
                        ],

                    "request_source":
                        "backend_api",
                }

                cursor.execute(
                    """
                    INSERT INTO
                        zvpn.controller_jobs (
                            job_type,
                            resource_type,
                            resource_id,
                            payload,
                            status,
                            attempts,
                            max_attempts,
                            available_at
                        )

                    VALUES (
                        'vpn_peer.regenerate',
                        'vpn_peer',
                        %s,
                        %s,
                        'pending',
                        0,
                        3,
                        now()
                    )

                    RETURNING
                        id,
                        status,
                        created_at
                    """,
                    (
                        peer["peer_id"],
                        Jsonb(payload),
                    ),
                )

                job = cursor.fetchone()

                if mail:
                    delivery = cursor.execute("""INSERT INTO zvpn.mail_delivery_jobs
                        (request_id,actor_id,vpn_user_id,creation_job_id,peer_id,credential_version,recipient,status)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,'waiting_provisioning') RETURNING id""",
                        (mail['request_id'], mail['actor'], peer['vpn_user_id'], job['id'], peer['peer_id'],
                         peer['credential_version']+1, peer['email_id'])).fetchone()
                    audit_event(cursor, actor_console_user_id=mail['actor'],
                                action='vpn_user.config.regenerate_and_mail.queued', resource_type='vpn_user',
                                resource_id=peer['vpn_user_id'], source_ip=mail.get('source_ip'),
                                details={'regeneration_job_id':str(job['id']), 'mail_job_id':str(delivery['id']),
                                         'credential_version':peer['credential_version']+1})
                    return {'job_id':str(job['id']), 'mail_job_id':str(delivery['id']), 'idempotent':False}

                return {
                    "job_id":
                        str(
                            job["id"]
                        ),

                    "username":
                        peer["username"],

                    "peer_id":
                        str(
                            peer["peer_id"]
                        ),

                    "vpn_ip":
                        peer["vpn_ip"],

                    "current_credential_version":
                        peer[
                            "credential_version"
                        ],

                    "target_credential_version":
                        (
                            peer[
                                "credential_version"
                            ]
                            + 1
                        ),

                    "status":
                        job["status"],

                    "idempotent":
                        False,
                }
