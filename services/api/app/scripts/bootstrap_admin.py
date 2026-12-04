import os
from pathlib import Path

import psycopg

from argon2 import PasswordHasher
from argon2.low_level import Type


password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def read_secret(path):
    value = Path(
        path
    ).read_text().strip()

    if not value:
        raise RuntimeError(
            f"Secret is empty: {path}"
        )

    return value


def main():

    db_password = read_secret(
        os.environ[
            "BOOTSTRAP_DB_PASSWORD_FILE"
        ]
    )

    admin_password = read_secret(
        os.environ[
            "BOOTSTRAP_ADMIN_PASSWORD_FILE"
        ]
    )

    if len(admin_password) < 12:
        raise RuntimeError(
            "Bootstrap password is too short"
        )

    username = os.getenv(
        "BOOTSTRAP_USERNAME",
        "admin",
    ).strip()

    display_name = os.getenv(
        "BOOTSTRAP_DISPLAY_NAME",
        "ZerohackVPN Administrator",
    ).strip()

    email = os.getenv(
        "BOOTSTRAP_EMAIL"
    )

    password_hash = (
        password_hasher.hash(
            admin_password
        )
    )

    connection = psycopg.connect(
        host=os.getenv(
            "DB_HOST",
            "zvpn-postgres",
        ),

        port=int(
            os.getenv(
                "DB_PORT",
                "5432",
            )
        ),

        dbname=os.getenv(
            "DB_NAME",
            "zerohackvpn",
        ),

        user=os.getenv(
            "DB_USER",
            "zvpn_dbadmin",
        ),

        password=db_password,
    )

    try:

        with connection.transaction():

            with connection.cursor() as cursor:

                cursor.execute(
                    """
                    SELECT count(*)
                    FROM zvpn.console_users
                    """
                )

                if cursor.fetchone()[0] != 0:
                    raise RuntimeError(
                        "Console users already exist; "
                        "bootstrap refused"
                    )

                cursor.execute(
                    """
                    SELECT id
                    FROM zvpn.roles
                    WHERE role_name='SuperAdmin'
                    """
                )

                role = cursor.fetchone()

                if not role:
                    raise RuntimeError(
                        "SuperAdmin role not found"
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
                        now(),
                        true
                    )
                    RETURNING id
                    """,
                    (
                        username,
                        display_name,
                        email,
                        password_hash,
                    ),
                )

                user_id = (
                    cursor.fetchone()[0]
                )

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
                        role[0],
                    ),
                )

        print(
            "Bootstrap SuperAdmin created successfully"
        )

        print(
            f"Username: {username}"
        )

        print(
            "Password: stored only in bootstrap secret file"
        )

        print(
            "Mandatory password change: yes"
        )

    finally:
        connection.close()


if __name__ == "__main__":
    main()
