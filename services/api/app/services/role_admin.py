from psycopg.errors import UniqueViolation

from app.db import get_connection

from app.services.admin_common import (
    AdminConflict,
    AdminNotFound,
    AdminValidationError,
    audit_event,
)


def _clean_role_name(
    value: str,
) -> str:

    value = (value or "").strip()

    if not value:

        raise AdminValidationError(
            "Role name is required"
        )

    if len(value) > 64:

        raise AdminValidationError(
            "Role name must not exceed 64 characters"
        )

    return value


def _fetch_role(
    cursor,
    role_id,
    *,
    for_update=False,
):

    sql = """
        SELECT
            id,
            role_name,
            description,
            is_system,
            created_at,
            updated_at

        FROM zvpn.roles

        WHERE id = %s
    """

    if for_update:
        sql += " FOR UPDATE"

    cursor.execute(
        sql,
        (
            role_id,
        ),
    )

    role = cursor.fetchone()

    if not role:

        raise AdminNotFound(
            "Role not found"
        )

    return role


def _role_permissions(
    cursor,
    role_id,
):

    cursor.execute(
        """
        SELECT
            p.id,
            p.permission_code,
            p.category,
            p.description

        FROM zvpn.role_permissions rp

        JOIN zvpn.permissions p
            ON p.id =
                rp.permission_id

        WHERE
            rp.role_id =
                %s

        ORDER BY
            p.category,
            p.permission_code
        """,
        (
            role_id,
        ),
    )

    return cursor.fetchall()


def _serialize_role(
    cursor,
    role,
):

    permissions = (
        _role_permissions(
            cursor,
            role["id"],
        )
    )

    return {

        "id":
            str(role["id"]),

        "role_name":
            role["role_name"],

        "description":
            role["description"],

        "is_system":
            role["is_system"],

        "created_at":
            role["created_at"],

        "updated_at":
            role["updated_at"],

        "permissions": [

            {
                "id":
                    str(item["id"]),

                "permission_code":
                    item[
                        "permission_code"
                    ],

                "category":
                    item["category"],

                "description":
                    item["description"],
            }

            for item
            in permissions
        ],
    }


def _load_permission_codes(
    cursor,
    permission_codes,
):

    unique_codes = sorted(
        {
            code.strip()

            for code
            in permission_codes

            if code
            and code.strip()
        }
    )

    if not unique_codes:
        return []

    cursor.execute(
        """
        SELECT
            id,
            permission_code,
            category,
            description

        FROM zvpn.permissions

        WHERE
            permission_code =
                ANY(%s)

        ORDER BY
            permission_code
        """,
        (
            unique_codes,
        ),
    )

    rows = cursor.fetchall()

    if len(rows) != len(
        unique_codes
    ):

        found = {
            row[
                "permission_code"
            ]

            for row
            in rows
        }

        missing = [

            code

            for code
            in unique_codes

            if code
            not in found
        ]

        raise AdminValidationError(
            "Unknown permission code(s): "
            + ", ".join(
                missing
            )
        )

    return rows


def list_permissions():

    with get_connection() as connection:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT
                    id,
                    permission_code,
                    category,
                    description,
                    created_at

                FROM zvpn.permissions

                ORDER BY
                    category,
                    permission_code
                """
            )

            return [

                {
                    "id":
                        str(row["id"]),

                    "permission_code":
                        row[
                            "permission_code"
                        ],

                    "category":
                        row["category"],

                    "description":
                        row["description"],

                    "created_at":
                        row["created_at"],
                }

                for row
                in cursor.fetchall()
            ]


def list_roles():

    with get_connection() as connection:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT
                    id,
                    role_name,
                    description,
                    is_system,
                    created_at,
                    updated_at

                FROM zvpn.roles

                ORDER BY
                    lower(role_name)
                """
            )

            return [

                _serialize_role(
                    cursor,
                    row,
                )

                for row
                in cursor.fetchall()
            ]


def get_role(
    role_id,
):

    with get_connection() as connection:

        with connection.cursor() as cursor:

            return _serialize_role(
                cursor,
                _fetch_role(
                    cursor,
                    role_id,
                ),
            )


def create_role(
    *,
    actor_console_user_id,
    role_name,
    description,
    permission_codes,
    source_ip=None,
):

    role_name = _clean_role_name(
        role_name
    )

    description = (
        description.strip()
        if description
        else None
    )

    try:

        with get_connection() as connection:

            with connection.cursor() as cursor:

                permissions = (
                    _load_permission_codes(
                        cursor,
                        permission_codes,
                    )
                )

                cursor.execute(
                    """
                    SELECT id

                    FROM zvpn.roles

                    WHERE
                        lower(role_name) =
                            lower(%s)
                    """,
                    (
                        role_name,
                    ),
                )

                if cursor.fetchone():

                    raise AdminConflict(
                        "Role name already exists"
                    )

                cursor.execute(
                    """
                    INSERT INTO zvpn.roles (
                        role_name,
                        description,
                        is_system
                    )

                    VALUES (
                        %s,
                        %s,
                        false
                    )

                    RETURNING
                        id,
                        role_name,
                        description,
                        is_system,
                        created_at,
                        updated_at
                    """,
                    (
                        role_name,
                        description,
                    ),
                )

                role = cursor.fetchone()

                for permission in permissions:

                    cursor.execute(
                        """
                        INSERT INTO
                            zvpn.role_permissions (
                                role_id,
                                permission_id
                            )

                        VALUES (
                            %s,
                            %s
                        )
                        """,
                        (
                            role["id"],
                            permission["id"],
                        ),
                    )

                audit_event(
                    cursor,

                    actor_console_user_id=
                        actor_console_user_id,

                    action=
                        "role.create",

                    resource_type=
                        "role",

                    resource_id=
                        role["id"],

                    source_ip=
                        source_ip,

                    new_values={

                        "role_name":
                            role[
                                "role_name"
                            ],

                        "description":
                            role[
                                "description"
                            ],

                        "permissions": [
                            permission[
                                "permission_code"
                            ]

                            for permission
                            in permissions
                        ],
                    },
                )

                return _serialize_role(
                    cursor,
                    role,
                )

    except UniqueViolation as exc:

        raise AdminConflict(
            "Role name already exists"
        ) from exc


def update_role(
    *,
    actor_console_user_id,
    role_id,
    changes,
    source_ip=None,
):

    allowed = {
        "role_name",
        "description",
    }

    if set(changes) - allowed:

        raise AdminValidationError(
            "Unsupported role field"
        )

    if not changes:

        raise AdminValidationError(
            "No changes supplied"
        )

    try:

        with get_connection() as connection:

            with connection.cursor() as cursor:

                role = _fetch_role(
                    cursor,
                    role_id,
                    for_update=True,
                )

                if role["is_system"]:

                    raise AdminValidationError(
                        "System roles cannot be modified"
                    )

                old_values = {

                    "role_name":
                        role["role_name"],

                    "description":
                        role["description"],
                }

                assignments = []
                params = []

                if "role_name" in changes:

                    role_name = (
                        _clean_role_name(
                            changes[
                                "role_name"
                            ]
                        )
                    )

                    cursor.execute(
                        """
                        SELECT id

                        FROM zvpn.roles

                        WHERE
                            lower(role_name) =
                                lower(%s)

                        AND
                            id <> %s
                        """,
                        (
                            role_name,
                            role_id,
                        ),
                    )

                    if cursor.fetchone():

                        raise AdminConflict(
                            "Role name already exists"
                        )

                    assignments.append(
                        "role_name = %s"
                    )

                    params.append(
                        role_name
                    )

                if "description" in changes:

                    description = (
                        changes[
                            "description"
                        ]
                    )

                    if description is not None:

                        description = (
                            description.strip()
                        )

                    assignments.append(
                        "description = %s"
                    )

                    params.append(
                        description
                    )

                params.append(
                    role_id
                )

                cursor.execute(
                    f"""
                    UPDATE zvpn.roles

                    SET {
                        ", ".join(
                            assignments
                        )
                    }

                    WHERE id = %s

                    RETURNING
                        id,
                        role_name,
                        description,
                        is_system,
                        created_at,
                        updated_at
                    """,
                    params,
                )

                updated = (
                    cursor.fetchone()
                )

                audit_event(
                    cursor,

                    actor_console_user_id=
                        actor_console_user_id,

                    action=
                        "role.update",

                    resource_type=
                        "role",

                    resource_id=
                        updated["id"],

                    source_ip=
                        source_ip,

                    old_values=
                        old_values,

                    new_values={

                        "role_name":
                            updated[
                                "role_name"
                            ],

                        "description":
                            updated[
                                "description"
                            ],
                    },
                )

                return _serialize_role(
                    cursor,
                    updated,
                )

    except UniqueViolation as exc:

        raise AdminConflict(
            "Role name already exists"
        ) from exc


def replace_role_permissions(
    *,
    actor_console_user_id,
    role_id,
    permission_codes,
    source_ip=None,
):

    with get_connection() as connection:

        with connection.cursor() as cursor:

            role = _fetch_role(
                cursor,
                role_id,
                for_update=True,
            )

            if role["is_system"]:

                raise AdminValidationError(
                    "System role permissions "
                    "cannot be modified"
                )

            old_permissions = (
                _role_permissions(
                    cursor,
                    role_id,
                )
            )

            new_permissions = (
                _load_permission_codes(
                    cursor,
                    permission_codes,
                )
            )

            cursor.execute(
                """
                DELETE FROM
                    zvpn.role_permissions

                WHERE
                    role_id = %s
                """,
                (
                    role_id,
                ),
            )

            for permission in new_permissions:

                cursor.execute(
                    """
                    INSERT INTO
                        zvpn.role_permissions (
                            role_id,
                            permission_id
                        )

                    VALUES (
                        %s,
                        %s
                    )
                    """,
                    (
                        role_id,
                        permission["id"],
                    ),
                )

            audit_event(
                cursor,

                actor_console_user_id=
                    actor_console_user_id,

                action=
                    "role.permissions.replace",

                resource_type=
                    "role",

                resource_id=
                    role["id"],

                source_ip=
                    source_ip,

                old_values={
                    "permissions": [
                        item[
                            "permission_code"
                        ]

                        for item
                        in old_permissions
                    ],
                },

                new_values={
                    "permissions": [
                        item[
                            "permission_code"
                        ]

                        for item
                        in new_permissions
                    ],
                },
            )

            updated = _fetch_role(
                cursor,
                role_id,
            )

            return _serialize_role(
                cursor,
                updated,
            )
