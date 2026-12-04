from psycopg.types.json import Jsonb


class AdminError(Exception):
    pass


class AdminNotFound(AdminError):
    pass


class AdminConflict(AdminError):
    pass


class AdminValidationError(AdminError):
    pass


def audit_event(
    cursor,
    *,
    actor_console_user_id,
    action,
    resource_type,
    resource_id=None,
    source_ip=None,
    result="success",
    old_values=None,
    new_values=None,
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
            old_values,
            new_values,
            details
        )
        VALUES (
            %s,
            'console',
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
            action,
            resource_type,
            resource_id,
            source_ip,
            result,
            Jsonb(old_values or {}),
            Jsonb(new_values or {}),
            Jsonb(details or {}),
        ),
    )
