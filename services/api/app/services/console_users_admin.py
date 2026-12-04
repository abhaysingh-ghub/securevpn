import re

from psycopg.errors import UniqueViolation

from app.core.security import (
    generate_token,
    hash_password,
)

from app.db import get_connection

from app.services.admin_common import (
    AdminConflict,
    AdminNotFound,
    AdminValidationError,
    audit_event,
)


_USERNAME_RE = re.compile(
    r"^[A-Za-z0-9._-]{3,64}$"
)


def _clean_username(value: str) -> str:

    value = (value or "").strip()

    if not _USERNAME_RE.fullmatch(value):

        raise AdminValidationError(
            "Username must be 3-64 characters and "
            "contain only letters, numbers, dot, "
            "underscore, or hyphen"
        )

    return value


def _clean_display_name(value: str) -> str:

    value = (value or "").strip()

    if not value:

        raise AdminValidationError(
            "Display name is required"
        )

    if len(value) > 128:

        raise AdminValidationError(
            "Display name must not exceed 128 characters"
        )

    return value


def _clean_email(value):

    if value is None:
        return None

    value = value.strip()

    if not value:
        return None

    if (
        len(value) > 254
        or "@" not in value
    ):

        raise AdminValidationError(
            "Invalid email address"
        )

    return value.lower()


def _fetch_user(
    cursor,
    user_id,
    *,
    for_update=False,
):

    sql = """
        SELECT
            id,
            username,
            display_name,
            email,
            status,
            mfa_enabled,
            failed_login_count,
            locked_until,
            last_login_at,
            auth_version,
            password_changed_at,
            must_change_password,
            created_at,
            updated_at

        FROM zvpn.console_users

        WHERE id = %s
    """

    if for_update:
        sql += " FOR UPDATE"

    cursor.execute(
        sql,
        (
            user_id,
        ),
    )

    row = cursor.fetchone()

    if not row:

        raise AdminNotFound(
            "Console user not found"
        )

    return row


def _fetch_roles(
    cursor,
    user_id,
):

    cursor.execute(
        """
        SELECT
            r.id,
            r.role_name,
            r.description,
            r.is_system

        FROM zvpn.console_user_roles cur

        JOIN zvpn.roles r
            ON r.id = cur.role_id

        WHERE cur.console_user_id = %s

        ORDER BY lower(r.role_name)
        """,
        (
            user_id,
        ),
    )

    return cursor.fetchall()


def _validate_role_ids(
    cursor,
    role_ids,
):

    unique_ids = list(
        dict.fromkeys(
            role_ids
        )
    )

    if not unique_ids:

        raise AdminValidationError(
            "At least one role must be assigned"
        )

    cursor.execute(
        """
        SELECT
            id,
            role_name

        FROM zvpn.roles

        WHERE id = ANY(%s)

        ORDER BY lower(role_name)
        """,
        (
            unique_ids,
        ),
    )

    rows = cursor.fetchall()

    if len(rows) != len(unique_ids):

        raise AdminValidationError(
            "One or more role IDs are invalid"
        )

    return rows


def _active_session_count(
    cursor,
    user_id,
):

    cursor.execute(
        """
        SELECT
            count(*) AS count

        FROM zvpn.console_sessions

        WHERE console_user_id = %s
          AND revoked_at IS NULL
          AND idle_expires_at > now()
          AND absolute_expires_at > now()
        """,
        (
            user_id,
        ),
    )

    return cursor.fetchone()[
        "count"
    ]


def _serialize_user(
    cursor,
    user,
):

    roles = _fetch_roles(
        cursor,
        user["id"],
    )

    return {

        "id":
            str(user["id"]),

        "username":
            user["username"],

        "display_name":
            user["display_name"],

        "email":
            user["email"],

        "status":
            user["status"],

        "mfa_enabled":
            user["mfa_enabled"],

        "failed_login_count":
            user["failed_login_count"],

        "locked_until":
            user["locked_until"],

        "last_login_at":
            user["last_login_at"],

        "auth_version":
            user["auth_version"],

        "password_changed_at":
            user["password_changed_at"],

        "must_change_password":
            user["must_change_password"],

        "created_at":
            user["created_at"],

        "updated_at":
            user["updated_at"],

        "active_session_count":
            _active_session_count(
                cursor,
                user["id"],
            ),

        "roles": [

            {
                "id":
                    str(role["id"]),

                "role_name":
                    role["role_name"],

                "description":
                    role["description"],

                "is_system":
                    role["is_system"],
            }

            for role in roles
        ],
    }


def list_console_users():

    with get_connection() as connection:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT
                    id,
                    username,
                    display_name,
                    email,
                    status,
                    mfa_enabled,
                    failed_login_count,
                    locked_until,
                    last_login_at,
                    auth_version,
                    password_changed_at,
                    must_change_password,
                    created_at,
                    updated_at

                FROM zvpn.console_users

                ORDER BY lower(username)
                """
            )

            return [

                _serialize_user(
                    cursor,
                    row,
                )

                for row
                in cursor.fetchall()
            ]


def get_console_user(
    user_id,
):

    with get_connection() as connection:

        with connection.cursor() as cursor:

            return _serialize_user(
                cursor,
                _fetch_user(
                    cursor,
                    user_id,
                ),
            )


def create_console_user(
    *,
    actor_console_user_id,
    username,
    display_name,
    email,
    role_ids,
    source_ip=None,
):

    username = _clean_username(
        username
    )

    display_name = _clean_display_name(
        display_name
    )

    email = _clean_email(
        email
    )

    # Generated only in memory.
    # PostgreSQL stores only the Argon2id hash.
    temporary_password = generate_token(
        18
    )

    password_hash = hash_password(
        temporary_password
    )

    try:

        with get_connection() as connection:

            with connection.cursor() as cursor:

                roles = _validate_role_ids(
                    cursor,
                    role_ids,
                )

                cursor.execute(
                    """
                    INSERT INTO zvpn.console_users (
                        username,
                        display_name,
                        email,
                        password_hash,
                        status,
                        mfa_enabled,
                        failed_login_count,
                        auth_version,
                        password_changed_at,
                        must_change_password
                    )
                    VALUES (
                        %s,
                        %s,
                        %s,
                        %s,
                        'active',
                        false,
                        0,
                        1,
                        NULL,
                        true
                    )
                    RETURNING
                        id,
                        username,
                        display_name,
                        email,
                        status,
                        mfa_enabled,
                        failed_login_count,
                        locked_until,
                        last_login_at,
                        auth_version,
                        password_changed_at,
                        must_change_password,
                        created_at,
                        updated_at
                    """,
                    (
                        username,
                        display_name,
                        email,
                        password_hash,
                    ),
                )

                user = cursor.fetchone()

                for role in roles:

                    cursor.execute(
                        """
                        INSERT INTO
                            zvpn.console_user_roles (
                                console_user_id,
                                role_id
                            )

                        VALUES (
                            %s,
                            %s
                        )
                        """,
                        (
                            user["id"],
                            role["id"],
                        ),
                    )

                audit_event(
                    cursor,

                    actor_console_user_id=
                        actor_console_user_id,

                    action=
                        "console_user.create",

                    resource_type=
                        "console_user",

                    resource_id=
                        user["id"],

                    source_ip=
                        source_ip,

                    new_values={

                        "username":
                            user["username"],

                        "display_name":
                            user[
                                "display_name"
                            ],

                        "email":
                            user["email"],

                        "status":
                            user["status"],

                        "roles": [
                            role["role_name"]
                            for role in roles
                        ],

                        "must_change_password":
                            True,
                    },
                )

                result = _serialize_user(
                    cursor,
                    user,
                )

                # Returned once.
                # Never written to audit_events.
                result[
                    "temporary_password"
                ] = temporary_password

                return result

    except UniqueViolation as exc:

        raise AdminConflict(
            "Username or email already exists"
        ) from exc


def update_console_user(
    *,
    actor_console_user_id,
    user_id,
    changes,
    source_ip=None,
):

    allowed = {
        "display_name",
        "email",
        "status",
    }

    if set(changes) - allowed:

        raise AdminValidationError(
            "Unsupported console user field"
        )

    if not changes:

        raise AdminValidationError(
            "No changes supplied"
        )

    try:

        with get_connection() as connection:

            with connection.cursor() as cursor:

                user = _fetch_user(
                    cursor,
                    user_id,
                    for_update=True,
                )

                old_values = {

                    "display_name":
                        user["display_name"],

                    "email":
                        user["email"],

                    "status":
                        user["status"],
                }

                assignments = []
                params = []

                if "display_name" in changes:

                    assignments.append(
                        "display_name = %s"
                    )

                    params.append(
                        _clean_display_name(
                            changes[
                                "display_name"
                            ]
                        )
                    )

                if "email" in changes:

                    assignments.append(
                        "email = %s"
                    )

                    params.append(
                        _clean_email(
                            changes["email"]
                        )
                    )

                if "status" in changes:

                    status = changes[
                        "status"
                    ]

                    if status not in (
                        "active",
                        "disabled",
                    ):

                        raise AdminValidationError(
                            "Status must be active or disabled"
                        )

                    if (
                        str(user["id"])
                        == str(
                            actor_console_user_id
                        )
                        and status
                        == "disabled"
                    ):

                        raise AdminValidationError(
                            "You cannot disable your own "
                            "currently authenticated account"
                        )

                    assignments.extend(
                        [
                            "status = %s",
                            "failed_login_count = 0",
                            "locked_until = NULL",
                        ]
                    )

                    params.append(
                        status
                    )

                    if status == "disabled":

                        assignments.append(
                            "auth_version = "
                            "auth_version + 1"
                        )

                params.append(
                    user_id
                )

                cursor.execute(
                    f"""
                    UPDATE zvpn.console_users

                    SET {
                        ", ".join(
                            assignments
                        )
                    }

                    WHERE id = %s

                    RETURNING
                        id,
                        username,
                        display_name,
                        email,
                        status,
                        mfa_enabled,
                        failed_login_count,
                        locked_until,
                        last_login_at,
                        auth_version,
                        password_changed_at,
                        must_change_password,
                        created_at,
                        updated_at
                    """,
                    params,
                )

                updated = cursor.fetchone()

                revoked_sessions = 0

                if (
                    changes.get(
                        "status"
                    )
                    == "disabled"
                ):

                    cursor.execute(
                        """
                        UPDATE zvpn.console_sessions

                        SET
                            revoked_at =
                                now(),

                            revoke_reason =
                                'account_disabled'

                        WHERE
                            console_user_id =
                                %s

                        AND
                            revoked_at IS NULL
                        """,
                        (
                            user_id,
                        ),
                    )

                    revoked_sessions = (
                        cursor.rowcount
                    )

                audit_event(
                    cursor,

                    actor_console_user_id=
                        actor_console_user_id,

                    action=
                        "console_user.update",

                    resource_type=
                        "console_user",

                    resource_id=
                        updated["id"],

                    source_ip=
                        source_ip,

                    old_values=
                        old_values,

                    new_values={

                        "display_name":
                            updated[
                                "display_name"
                            ],

                        "email":
                            updated["email"],

                        "status":
                            updated["status"],
                    },

                    details={
                        "revoked_sessions":
                            revoked_sessions,
                    },
                )

                return _serialize_user(
                    cursor,
                    updated,
                )

    except UniqueViolation as exc:

        raise AdminConflict(
            "Email already exists"
        ) from exc


def replace_console_user_roles(
    *,
    actor_console_user_id,
    user_id,
    role_ids,
    source_ip=None,
):

    if (
        str(user_id)
        == str(
            actor_console_user_id
        )
    ):

        raise AdminValidationError(
            "You cannot change roles on your own "
            "currently authenticated account"
        )

    with get_connection() as connection:

        with connection.cursor() as cursor:

            user = _fetch_user(
                cursor,
                user_id,
                for_update=True,
            )

            old_roles = _fetch_roles(
                cursor,
                user_id,
            )

            new_roles = (
                _validate_role_ids(
                    cursor,
                    role_ids,
                )
            )

            cursor.execute(
                """
                DELETE FROM
                    zvpn.console_user_roles

                WHERE
                    console_user_id =
                        %s
                """,
                (
                    user_id,
                ),
            )

            for role in new_roles:

                cursor.execute(
                    """
                    INSERT INTO
                        zvpn.console_user_roles (
                            console_user_id,
                            role_id
                        )

                    VALUES (
                        %s,
                        %s
                    )
                    """,
                    (
                        user_id,
                        role["id"],
                    ),
                )

            # Force target account to authenticate again.
            cursor.execute(
                """
                UPDATE zvpn.console_users

                SET
                    auth_version =
                        auth_version + 1

                WHERE id = %s
                """,
                (
                    user_id,
                ),
            )

            cursor.execute(
                """
                UPDATE zvpn.console_sessions

                SET
                    revoked_at =
                        now(),

                    revoke_reason =
                        'roles_changed'

                WHERE
                    console_user_id =
                        %s

                AND
                    revoked_at IS NULL
                """,
                (
                    user_id,
                ),
            )

            revoked_sessions = (
                cursor.rowcount
            )

            audit_event(
                cursor,

                actor_console_user_id=
                    actor_console_user_id,

                action=
                    "console_user.roles.replace",

                resource_type=
                    "console_user",

                resource_id=
                    user["id"],

                source_ip=
                    source_ip,

                old_values={
                    "roles": [
                        role["role_name"]
                        for role in old_roles
                    ],
                },

                new_values={
                    "roles": [
                        role["role_name"]
                        for role in new_roles
                    ],
                },

                details={
                    "revoked_sessions":
                        revoked_sessions,
                },
            )

            updated = _fetch_user(
                cursor,
                user_id,
            )

            return _serialize_user(
                cursor,
                updated,
            )


def reset_console_user_password(
    *,
    actor_console_user_id,
    user_id,
    source_ip=None,
):

    temporary_password = (
        generate_token(
            18
        )
    )

    password_hash = (
        hash_password(
            temporary_password
        )
    )

    with get_connection() as connection:

        with connection.cursor() as cursor:

            user = _fetch_user(
                cursor,
                user_id,
                for_update=True,
            )

            cursor.execute(
                """
                UPDATE zvpn.console_users

                SET
                    password_hash =
                        %s,

                    auth_version =
                        auth_version + 1,

                    password_changed_at =
                        NULL,

                    must_change_password =
                        true,

                    failed_login_count =
                        0,

                    locked_until =
                        NULL,

                    status =
                        CASE

                            WHEN status =
                                'locked'

                            THEN 'active'

                            ELSE status

                        END

                WHERE id = %s

                RETURNING
                    id,
                    username,
                    display_name,
                    email,
                    status,
                    mfa_enabled,
                    failed_login_count,
                    locked_until,
                    last_login_at,
                    auth_version,
                    password_changed_at,
                    must_change_password,
                    created_at,
                    updated_at
                """,
                (
                    password_hash,
                    user_id,
                ),
            )

            updated = cursor.fetchone()

            cursor.execute(
                """
                UPDATE zvpn.console_sessions

                SET
                    revoked_at =
                        now(),

                    revoke_reason =
                        'password_reset'

                WHERE
                    console_user_id =
                        %s

                AND
                    revoked_at IS NULL
                """,
                (
                    user_id,
                ),
            )

            revoked_sessions = (
                cursor.rowcount
            )

            audit_event(
                cursor,

                actor_console_user_id=
                    actor_console_user_id,

                action=
                    "console_user.password.reset",

                resource_type=
                    "console_user",

                resource_id=
                    user["id"],

                source_ip=
                    source_ip,

                new_values={
                    "must_change_password":
                        True,
                },

                details={
                    "revoked_sessions":
                        revoked_sessions,
                },
            )

            result = _serialize_user(
                cursor,
                updated,
            )

            result[
                "temporary_password"
            ] = temporary_password

            return result


def revoke_console_user_sessions(
    *,
    actor_console_user_id,
    user_id,
    source_ip=None,
):

    with get_connection() as connection:

        with connection.cursor() as cursor:

            user = _fetch_user(
                cursor,
                user_id,
                for_update=True,
            )

            cursor.execute(
                """
                UPDATE zvpn.console_sessions

                SET
                    revoked_at =
                        now(),

                    revoke_reason =
                        'admin_revoked'

                WHERE
                    console_user_id =
                        %s

                AND
                    revoked_at IS NULL
                """,
                (
                    user_id,
                ),
            )

            revoked_sessions = (
                cursor.rowcount
            )

            audit_event(
                cursor,

                actor_console_user_id=
                    actor_console_user_id,

                action=
                    "console_session.revoke",

                resource_type=
                    "console_user",

                resource_id=
                    user["id"],

                source_ip=
                    source_ip,

                details={
                    "revoked_sessions":
                        revoked_sessions,
                },
            )

            return {

                "user_id":
                    str(user["id"]),

                "username":
                    user["username"],

                "revoked_sessions":
                    revoked_sessions,
            }
