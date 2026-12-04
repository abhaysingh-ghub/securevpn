from typing import Literal
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    Response,
)

from pydantic import (
    BaseModel,
    Field,
)

from app.api.dependencies import (
    require_permission,
)

from app.services.admin_common import (
    AdminConflict,
    AdminNotFound,
    AdminValidationError,
)

from app.services.console_users_admin import (
    create_console_user,
    get_console_user,
    list_console_users,
    replace_console_user_roles,
    reset_console_user_password,
    revoke_console_user_sessions,
    update_console_user,
)

from app.services.role_admin import (
    create_role,
    get_role,
    list_permissions,
    list_roles,
    replace_role_permissions,
    update_role,
)


router = APIRouter(
    prefix="/admin",
    tags=["Administration"],
)


# ============================================================
# Request Models
# ============================================================

class ConsoleUserCreateRequest(BaseModel):

    username: str = Field(
        min_length=3,
        max_length=64,
    )

    display_name: str = Field(
        min_length=1,
        max_length=128,
    )

    email: str | None = Field(
        default=None,
        max_length=254,
    )

    role_ids: list[UUID] = Field(
        min_length=1
    )


class ConsoleUserUpdateRequest(BaseModel):

    display_name: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
    )

    email: str | None = Field(
        default=None,
        max_length=254,
    )

    status: (
        Literal[
            "active",
            "disabled",
        ]
        | None
    ) = None


class ConsoleUserRolesRequest(BaseModel):

    role_ids: list[UUID] = Field(
        min_length=1
    )


class RoleCreateRequest(BaseModel):

    role_name: str = Field(
        min_length=1,
        max_length=64,
    )

    description: str | None = None

    permission_codes: list[str] = Field(
        default_factory=list
    )


class RoleUpdateRequest(BaseModel):

    role_name: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
    )

    description: str | None = None


class RolePermissionsRequest(BaseModel):

    permission_codes: list[str] = Field(
        default_factory=list
    )


# ============================================================
# Helpers
# ============================================================

def _client_ip(
    request: Request,
):

    if request.client:

        return request.client.host

    return None


def _translate_admin_error(
    exc,
):

    if isinstance(
        exc,
        AdminNotFound,
    ):

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    if isinstance(
        exc,
        AdminConflict,
    ):

        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc

    if isinstance(
        exc,
        AdminValidationError,
    ):

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    raise exc


# ============================================================
# Console Users
# ============================================================

@router.get(
    "/console-users"
)
def api_list_console_users(

    _session=Depends(
        require_permission(
            "console_user.view"
        )
    ),

):

    return list_console_users()


@router.post(
    "/console-users",
    status_code=201,
)
def api_create_console_user(

    payload:
        ConsoleUserCreateRequest,

    request:
        Request,

    response:
        Response,

    session=Depends(
        require_permission(
            "console_user.manage",
            csrf_protect=True,
        )
    ),

):

    try:

        result = (
            create_console_user(

                actor_console_user_id=
                    session.console_user_id,

                username=
                    payload.username,

                display_name=
                    payload.display_name,

                email=
                    payload.email,

                role_ids=
                    payload.role_ids,

                source_ip=
                    _client_ip(
                        request
                    ),
            )
        )

        response.headers[
            "Cache-Control"
        ] = "no-store"

        response.headers[
            "Pragma"
        ] = "no-cache"

        return result

    except (
        AdminNotFound,
        AdminConflict,
        AdminValidationError,
    ) as exc:

        _translate_admin_error(
            exc
        )


@router.get(
    "/console-users/{user_id}"
)
def api_get_console_user(

    user_id:
        UUID,

    _session=Depends(
        require_permission(
            "console_user.view"
        )
    ),

):

    try:

        return get_console_user(
            user_id
        )

    except (
        AdminNotFound,
        AdminConflict,
        AdminValidationError,
    ) as exc:

        _translate_admin_error(
            exc
        )


@router.patch(
    "/console-users/{user_id}"
)
def api_update_console_user(

    user_id:
        UUID,

    payload:
        ConsoleUserUpdateRequest,

    request:
        Request,

    session=Depends(
        require_permission(
            "console_user.manage",
            csrf_protect=True,
        )
    ),

):

    try:

        return update_console_user(

            actor_console_user_id=
                session.console_user_id,

            user_id=
                user_id,

            changes=
                payload.model_dump(
                    exclude_unset=True
                ),

            source_ip=
                _client_ip(
                    request
                ),
        )

    except (
        AdminNotFound,
        AdminConflict,
        AdminValidationError,
    ) as exc:

        _translate_admin_error(
            exc
        )


@router.put(
    "/console-users/{user_id}/roles"
)
def api_replace_console_user_roles(

    user_id:
        UUID,

    payload:
        ConsoleUserRolesRequest,

    request:
        Request,

    session=Depends(
        require_permission(
            "role.manage",
            csrf_protect=True,
        )
    ),

):

    try:

        return (
            replace_console_user_roles(

                actor_console_user_id=
                    session.console_user_id,

                user_id=
                    user_id,

                role_ids=
                    payload.role_ids,

                source_ip=
                    _client_ip(
                        request
                    ),
            )
        )

    except (
        AdminNotFound,
        AdminConflict,
        AdminValidationError,
    ) as exc:

        _translate_admin_error(
            exc
        )


@router.post(
    "/console-users/{user_id}/password-reset"
)
def api_reset_console_user_password(

    user_id:
        UUID,

    request:
        Request,

    response:
        Response,

    session=Depends(
        require_permission(
            "console_user.manage",
            csrf_protect=True,
        )
    ),

):

    try:

        result = (
            reset_console_user_password(

                actor_console_user_id=
                    session.console_user_id,

                user_id=
                    user_id,

                source_ip=
                    _client_ip(
                        request
                    ),
            )
        )

        response.headers[
            "Cache-Control"
        ] = "no-store"

        response.headers[
            "Pragma"
        ] = "no-cache"

        return result

    except (
        AdminNotFound,
        AdminConflict,
        AdminValidationError,
    ) as exc:

        _translate_admin_error(
            exc
        )


@router.post(
    "/console-users/{user_id}/sessions/revoke"
)
def api_revoke_console_user_sessions(

    user_id:
        UUID,

    request:
        Request,

    session=Depends(
        require_permission(
            "console_session.revoke",
            csrf_protect=True,
        )
    ),

):

    try:

        return (
            revoke_console_user_sessions(

                actor_console_user_id=
                    session.console_user_id,

                user_id=
                    user_id,

                source_ip=
                    _client_ip(
                        request
                    ),
            )
        )

    except (
        AdminNotFound,
        AdminConflict,
        AdminValidationError,
    ) as exc:

        _translate_admin_error(
            exc
        )


# ============================================================
# Roles
# ============================================================

@router.get(
    "/roles"
)
def api_list_roles(

    _session=Depends(
        require_permission(
            "role.view"
        )
    ),

):

    return list_roles()


@router.get(
    "/roles/{role_id}"
)
def api_get_role(

    role_id:
        UUID,

    _session=Depends(
        require_permission(
            "role.view"
        )
    ),

):

    try:

        return get_role(
            role_id
        )

    except (
        AdminNotFound,
        AdminConflict,
        AdminValidationError,
    ) as exc:

        _translate_admin_error(
            exc
        )


@router.post(
    "/roles",
    status_code=201,
)
def api_create_role(

    payload:
        RoleCreateRequest,

    request:
        Request,

    session=Depends(
        require_permission(
            "role.manage",
            csrf_protect=True,
        )
    ),

):

    try:

        return create_role(

            actor_console_user_id=
                session.console_user_id,

            role_name=
                payload.role_name,

            description=
                payload.description,

            permission_codes=
                payload.permission_codes,

            source_ip=
                _client_ip(
                    request
                ),
        )

    except (
        AdminNotFound,
        AdminConflict,
        AdminValidationError,
    ) as exc:

        _translate_admin_error(
            exc
        )


@router.patch(
    "/roles/{role_id}"
)
def api_update_role(

    role_id:
        UUID,

    payload:
        RoleUpdateRequest,

    request:
        Request,

    session=Depends(
        require_permission(
            "role.manage",
            csrf_protect=True,
        )
    ),

):

    try:

        return update_role(

            actor_console_user_id=
                session.console_user_id,

            role_id=
                role_id,

            changes=
                payload.model_dump(
                    exclude_unset=True
                ),

            source_ip=
                _client_ip(
                    request
                ),
        )

    except (
        AdminNotFound,
        AdminConflict,
        AdminValidationError,
    ) as exc:

        _translate_admin_error(
            exc
        )


@router.put(
    "/roles/{role_id}/permissions"
)
def api_replace_role_permissions(

    role_id:
        UUID,

    payload:
        RolePermissionsRequest,

    request:
        Request,

    session=Depends(
        require_permission(
            "role.manage",
            csrf_protect=True,
        )
    ),

):

    try:

        return replace_role_permissions(

            actor_console_user_id=
                session.console_user_id,

            role_id=
                role_id,

            permission_codes=
                payload.permission_codes,

            source_ip=
                _client_ip(
                    request
                ),
        )

    except (
        AdminNotFound,
        AdminConflict,
        AdminValidationError,
    ) as exc:

        _translate_admin_error(
            exc
        )


# ============================================================
# Permissions
# ============================================================

@router.get(
    "/permissions"
)
def api_list_permissions(

    _session=Depends(
        require_permission(
            "role.view"
        )
    ),

):

    return list_permissions()
