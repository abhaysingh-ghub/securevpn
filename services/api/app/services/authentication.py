from dataclasses import dataclass

from psycopg.types.json import Jsonb

from app.db import get_connection

from app.core.security import (
    generate_token,
    hash_password,
    password_needs_rehash,
    token_hash,
    verify_dummy_password,
    verify_password,
)


class AuthenticationError(Exception):
    pass


class InvalidCredentials(AuthenticationError):
    pass


class InvalidSession(AuthenticationError):
    pass


class PasswordPolicyError(AuthenticationError):
    pass


@dataclass
class AuthenticatedSession:
    session_id: str
    console_user_id: str
    username: str
    display_name: str
    email: str | None
    must_change_password: bool
    auth_version: int
    csrf_token_hash: bytes
    roles: list[str]
    permissions: list[str]


AUTH_SETTING_KEYS = (
    "auth.password_min_length",
    "auth.max_failed_login_attempts",
    "auth.lockout_duration_minutes",
    "auth.session_idle_timeout_minutes",
    "auth.session_absolute_timeout_hours",
    "auth.max_active_sessions_per_user",
    "auth.session_token_bytes",
)


def _load_auth_settings(cursor):

    cursor.execute(
        """
        SELECT
            setting_key,
            setting_value
        FROM zvpn.system_settings
        WHERE setting_key = ANY(%s)
        """,
        (
            list(AUTH_SETTING_KEYS),
        ),
    )

    values = {
        row["setting_key"]:
            row["setting_value"]
        for row in cursor.fetchall()
    }

    missing = (
        set(AUTH_SETTING_KEYS)
        - set(values.keys())
    )

    if missing:
        raise AuthenticationError(
            "Authentication settings are incomplete"
        )

    return {
        key: int(values[key])
        for key in AUTH_SETTING_KEYS
    }


def _audit(
    cursor,
    *,
    actor_console_user_id=None,
    action,
    result,
    source_ip=None,
    resource_type=None,
    resource_id=None,
    details=None,
):

    cursor.execute(
        """
        INSERT INTO zvpn.audit_events (
            actor_console_user_id,
            actor_type,
            action,
            resource_type,
            resource_id,
            source_ip,
            result,
            details
        )
        VALUES (
            %s,
            %s,
            %s,
            %s,
            %s,
            %s,
            %s,
            %s
        )
        """,
        (
            actor_console_user_id,
            (
                "console"
                if actor_console_user_id
                else "system"
            ),
            action,
            resource_type,
            resource_id,
            source_ip,
            result,
            Jsonb(details or {}),
        ),
    )


def _load_roles_permissions(
    cursor,
    console_user_id,
):

    cursor.execute(
        """
        SELECT DISTINCT
            r.role_name
        FROM zvpn.console_user_roles cur
        JOIN zvpn.roles r
            ON r.id=cur.role_id
        WHERE cur.console_user_id=%s
        ORDER BY r.role_name
        """,
        (
            console_user_id,
        ),
    )

    roles = [
        row["role_name"]
        for row in cursor.fetchall()
    ]

    cursor.execute(
        """
        SELECT DISTINCT
            p.permission_code
        FROM zvpn.console_user_roles cur
        JOIN zvpn.role_permissions rp
            ON rp.role_id=cur.role_id
        JOIN zvpn.permissions p
            ON p.id=rp.permission_id
        WHERE cur.console_user_id=%s
        ORDER BY p.permission_code
        """,
        (
            console_user_id,
        ),
    )

    permissions = [
        row["permission_code"]
        for row in cursor.fetchall()
    ]

    return roles, permissions


def login(
    *,
    username,
    password,
    source_ip=None,
    user_agent=None,
):

    username = username.strip()

    connection = get_connection()

    try:

        cursor = connection.cursor()

        auth_settings = (
            _load_auth_settings(cursor)
        )

        cursor.execute(
            """
            SELECT
                id,
                username,
                display_name,
                email,
                password_hash,
                status,
                failed_login_count,
                locked_until,
                auth_version,
                must_change_password
            FROM zvpn.console_users
            WHERE lower(username)=lower(%s)
            FOR UPDATE
            """,
            (
                username,
            ),
        )

        user = cursor.fetchone()

        if not user:

            verify_dummy_password(password)

            _audit(
                cursor,
                action="auth.login",
                result="failure",
                source_ip=source_ip,
                details={
                    "reason":
                        "invalid_credentials",
                },
            )

            connection.commit()

            raise InvalidCredentials(
                "Invalid username or password"
            )

        # ----------------------------------------------------
        # Temporary lockout
        # ----------------------------------------------------

        cursor.execute(
            """
            SELECT
                now() AS database_time
            """
        )

        database_time = (
            cursor.fetchone()[
                "database_time"
            ]
        )

        if (
            user["status"] == "locked"
            and user["locked_until"]
            and user["locked_until"]
            <= database_time
        ):

            cursor.execute(
                """
                UPDATE zvpn.console_users
                SET
                    status='active',
                    failed_login_count=0,
                    locked_until=NULL
                WHERE id=%s
                """,
                (
                    user["id"],
                ),
            )

            user["status"] = "active"
            user["failed_login_count"] = 0
            user["locked_until"] = None

        password_valid = verify_password(
            user["password_hash"],
            password,
        )

        if (
            user["status"] != "active"
            or not password_valid
        ):

            failed_count = (
                user["failed_login_count"]
                + 1
            )

            max_attempts = auth_settings[
                "auth.max_failed_login_attempts"
            ]

            if (
                user["status"] == "active"
                and failed_count >= max_attempts
            ):

                lock_minutes = auth_settings[
                    "auth.lockout_duration_minutes"
                ]

                cursor.execute(
                    """
                    UPDATE zvpn.console_users
                    SET
                        failed_login_count=%s,
                        status='locked',
                        locked_until=
                            now()
                            + (
                                %s
                                * interval '1 minute'
                            )
                    WHERE id=%s
                    """,
                    (
                        failed_count,
                        lock_minutes,
                        user["id"],
                    ),
                )

                reason = "account_locked"

            elif user["status"] == "active":

                cursor.execute(
                    """
                    UPDATE zvpn.console_users
                    SET failed_login_count=%s
                    WHERE id=%s
                    """,
                    (
                        failed_count,
                        user["id"],
                    ),
                )

                reason = (
                    "invalid_credentials"
                )

            else:

                reason = (
                    "account_not_active"
                )

            _audit(
                cursor,
                actor_console_user_id=user["id"],
                action="auth.login",
                result="failure",
                source_ip=source_ip,
                resource_type="console_user",
                resource_id=user["id"],
                details={
                    "reason": reason,
                },
            )

            connection.commit()

            raise InvalidCredentials(
                "Invalid username or password"
            )

        # ----------------------------------------------------
        # Opportunistic Argon2 rehash
        # ----------------------------------------------------

        if password_needs_rehash(
            user["password_hash"]
        ):

            cursor.execute(
                """
                UPDATE zvpn.console_users
                SET password_hash=%s
                WHERE id=%s
                """,
                (
                    hash_password(password),
                    user["id"],
                ),
            )

        cursor.execute(
            """
            UPDATE zvpn.console_users
            SET
                failed_login_count=0,
                locked_until=NULL,
                status='active',
                last_login_at=now()
            WHERE id=%s
            """,
            (
                user["id"],
            ),
        )

        # ----------------------------------------------------
        # Enforce maximum active sessions.
        # Oldest active sessions are revoked first.
        # ----------------------------------------------------

        cursor.execute(
            """
            SELECT id
            FROM zvpn.console_sessions
            WHERE console_user_id=%s
            AND revoked_at IS NULL
            AND idle_expires_at > now()
            AND absolute_expires_at > now()
            AND auth_version=%s
            ORDER BY created_at ASC
            FOR UPDATE
            """,
            (
                user["id"],
                user["auth_version"],
            ),
        )

        active_sessions = (
            cursor.fetchall()
        )

        max_sessions = auth_settings[
            "auth.max_active_sessions_per_user"
        ]

        revoke_count = (
            len(active_sessions)
            - max_sessions
            + 1
        )

        if revoke_count > 0:

            for session in (
                active_sessions[
                    :revoke_count
                ]
            ):

                cursor.execute(
                    """
                    UPDATE zvpn.console_sessions
                    SET
                        revoked_at=now(),
                        revoke_reason=
                            'session_limit'
                    WHERE id=%s
                    """,
                    (
                        session["id"],
                    ),
                )

        token_bytes = auth_settings[
            "auth.session_token_bytes"
        ]

        session_token = generate_token(
            token_bytes
        )

        csrf_token = generate_token(32)

        cursor.execute(
            """
            INSERT INTO zvpn.console_sessions (
                console_user_id,
                session_token_hash,
                csrf_token_hash,
                auth_version,
                created_ip,
                user_agent,
                idle_expires_at,
                absolute_expires_at
            )
            VALUES (
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                now()
                    + (
                        %s
                        * interval '1 minute'
                    ),
                now()
                    + (
                        %s
                        * interval '1 hour'
                    )
            )
            RETURNING id
            """,
            (
                user["id"],
                token_hash(session_token),
                token_hash(csrf_token),
                user["auth_version"],
                source_ip,
                (
                    user_agent[:1024]
                    if user_agent
                    else None
                ),
                auth_settings[
                    "auth.session_idle_timeout_minutes"
                ],
                auth_settings[
                    "auth.session_absolute_timeout_hours"
                ],
            ),
        )

        session_id = (
            cursor.fetchone()["id"]
        )

        roles, permissions = (
            _load_roles_permissions(
                cursor,
                user["id"],
            )
        )

        _audit(
            cursor,
            actor_console_user_id=user["id"],
            action="auth.login",
            result="success",
            source_ip=source_ip,
            resource_type="console_session",
            resource_id=session_id,
        )

        connection.commit()

        return {
            "session_token":
                session_token,

            "csrf_token":
                csrf_token,

            "session_id":
                str(session_id),

            "user": {
                "id":
                    str(user["id"]),

                "username":
                    user["username"],

                "display_name":
                    user["display_name"],

                "email":
                    user["email"],

                "must_change_password":
                    user[
                        "must_change_password"
                    ],

                "roles":
                    roles,

                "permissions":
                    permissions,
            },
        }

    except AuthenticationError:
        raise

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def authenticate_session(
    session_token: str,
):

    if not session_token:
        raise InvalidSession(
            "Authentication required"
        )

    session_digest = token_hash(
        session_token
    )

    connection = get_connection()

    try:

        cursor = connection.cursor()

        auth_settings = (
            _load_auth_settings(cursor)
        )

        cursor.execute(
            """
            SELECT
                s.id AS session_id,
                s.console_user_id,
                s.csrf_token_hash,
                s.auth_version
                    AS session_auth_version,
                s.revoked_at,
                s.idle_expires_at,
                s.absolute_expires_at,

                u.username,
                u.display_name,
                u.email,
                u.status,
                u.auth_version,
                u.must_change_password

            FROM zvpn.console_sessions s

            JOIN zvpn.console_users u
                ON u.id=s.console_user_id

            WHERE
                s.session_token_hash=%s

            FOR UPDATE OF s
            """,
            (
                session_digest,
            ),
        )

        row = cursor.fetchone()

        if not row:

            connection.rollback()

            raise InvalidSession(
                "Authentication required"
            )

        cursor.execute(
            "SELECT now() AS database_time"
        )

        now = cursor.fetchone()[
            "database_time"
        ]

        invalid_reason = None

        if row["revoked_at"]:
            invalid_reason = "revoked"

        elif (
            row["idle_expires_at"]
            <= now
        ):
            invalid_reason = "idle_expired"

        elif (
            row["absolute_expires_at"]
            <= now
        ):
            invalid_reason = (
                "absolute_expired"
            )

        elif (
            row["status"]
            != "active"
        ):
            invalid_reason = (
                "account_not_active"
            )

        elif (
            row["session_auth_version"]
            != row["auth_version"]
        ):
            invalid_reason = (
                "auth_version_changed"
            )

        if invalid_reason:

            if not row["revoked_at"]:

                cursor.execute(
                    """
                    UPDATE zvpn.console_sessions
                    SET
                        revoked_at=now(),
                        revoke_reason=%s
                    WHERE id=%s
                    """,
                    (
                        invalid_reason,
                        row["session_id"],
                    ),
                )

                connection.commit()

            else:
                connection.rollback()

            raise InvalidSession(
                "Authentication required"
            )

        idle_minutes = auth_settings[
            "auth.session_idle_timeout_minutes"
        ]

        cursor.execute(
            """
            UPDATE zvpn.console_sessions
            SET
                last_seen_at=now(),
                idle_expires_at=
                    LEAST(
                        now()
                            + (
                                %s
                                * interval '1 minute'
                            ),
                        absolute_expires_at
                    )
            WHERE id=%s
            """,
            (
                idle_minutes,
                row["session_id"],
            ),
        )

        roles, permissions = (
            _load_roles_permissions(
                cursor,
                row[
                    "console_user_id"
                ],
            )
        )

        connection.commit()

        return AuthenticatedSession(
            session_id=str(
                row["session_id"]
            ),
            console_user_id=str(
                row[
                    "console_user_id"
                ]
            ),
            username=row["username"],
            display_name=
                row["display_name"],
            email=row["email"],
            must_change_password=
                row[
                    "must_change_password"
                ],
            auth_version=
                row["auth_version"],
            csrf_token_hash=bytes(
                row[
                    "csrf_token_hash"
                ]
            ),
            roles=roles,
            permissions=permissions,
        )

    except AuthenticationError:
        raise

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def logout(
    *,
    session_id,
    console_user_id,
    source_ip=None,
):

    with get_connection() as connection:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                UPDATE zvpn.console_sessions
                SET
                    revoked_at=
                        COALESCE(
                            revoked_at,
                            now()
                        ),
                    revoke_reason=
                        COALESCE(
                            revoke_reason,
                            'logout'
                        )
                WHERE id=%s
                """,
                (
                    session_id,
                ),
            )

            _audit(
                cursor,
                actor_console_user_id=
                    console_user_id,
                action="auth.logout",
                result="success",
                source_ip=source_ip,
                resource_type=
                    "console_session",
                resource_id=session_id,
            )


def change_password(
    *,
    session_id,
    console_user_id,
    current_password,
    new_password,
    source_ip=None,
):

    connection = get_connection()

    try:

        cursor = connection.cursor()

        settings = (
            _load_auth_settings(cursor)
        )

        minimum_length = settings[
            "auth.password_min_length"
        ]

        if len(new_password) < minimum_length:

            raise PasswordPolicyError(
                f"Password must be at least "
                f"{minimum_length} characters"
            )

        cursor.execute(
            """
            SELECT
                password_hash,
                auth_version
            FROM zvpn.console_users
            WHERE id=%s
            FOR UPDATE
            """,
            (
                console_user_id,
            ),
        )

        user = cursor.fetchone()

        if not user:

            raise InvalidSession(
                "Authentication required"
            )

        if not verify_password(
            user["password_hash"],
            current_password,
        ):

            raise InvalidCredentials(
                "Current password is incorrect"
            )

        if verify_password(
            user["password_hash"],
            new_password,
        ):

            raise PasswordPolicyError(
                "New password must differ "
                "from the current password"
            )

        new_auth_version = (
            user["auth_version"] + 1
        )

        cursor.execute(
            """
            UPDATE zvpn.console_users
            SET
                password_hash=%s,
                auth_version=%s,
                password_changed_at=now(),
                must_change_password=false,
                failed_login_count=0,
                locked_until=NULL,
                status='active'
            WHERE id=%s
            """,
            (
                hash_password(
                    new_password
                ),
                new_auth_version,
                console_user_id,
            ),
        )

        # Keep the current session valid.
        cursor.execute(
            """
            UPDATE zvpn.console_sessions
            SET auth_version=%s
            WHERE id=%s
            AND console_user_id=%s
            """,
            (
                new_auth_version,
                session_id,
                console_user_id,
            ),
        )

        # Revoke every other active session.
        cursor.execute(
            """
            UPDATE zvpn.console_sessions
            SET
                revoked_at=now(),
                revoke_reason=
                    'password_changed'
            WHERE console_user_id=%s
            AND id<>%s
            AND revoked_at IS NULL
            """,
            (
                console_user_id,
                session_id,
            ),
        )

        _audit(
            cursor,
            actor_console_user_id=
                console_user_id,
            action="auth.password.change",
            result="success",
            source_ip=source_ip,
            resource_type="console_user",
            resource_id=console_user_id,
        )

        connection.commit()

    except AuthenticationError:
        connection.rollback()
        raise

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# Authorization Denial Audit
# ============================================================

def audit_authorization_denial(
    *,
    console_user_id,
    permission_code,
    source_ip=None,
    reason="permission_denied",
):

    try:

        with get_connection() as connection:

            with connection.cursor() as cursor:

                _audit(
                    cursor,
                    actor_console_user_id=
                        console_user_id,
                    action=
                        "authorization.denied",
                    result=
                        "denied",
                    source_ip=
                        source_ip,
                    resource_type=
                        "permission",
                    details={
                        "permission":
                            permission_code,
                        "reason":
                            reason,
                    },
                )

    except Exception:

        # Authorization remains denied even if the
        # audit write itself cannot be persisted.
        pass
