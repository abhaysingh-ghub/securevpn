from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
)

from fastapi.responses import Response

from pydantic import BaseModel

from app.api.dependencies import (
    require_authenticated,
    require_permission,
)

from app.services.bulk_delete import (
    BulkDeleteConflict,
    BulkDeleteNotFound,
    get_bulk_operation,
    list_import_batches,
    queue_import_batch_delete,
    retry_failed_delete_operation,
)

from app.services.bulk_selected import (
    BulkSelectedConflict,
    BulkSelectedNotFound,
    BulkSelectedValidation,
    queue_selected_users_operation,
)

from app.services.bulk_config_export import (
    BulkConfigExportConflict,
    BulkConfigExportError,
    BulkConfigExportNotFound,
    export_import_configs,
)


from app.services.selected_config_export import (
    SelectedConfigExportConflict,
    SelectedConfigExportError,
    SelectedConfigExportNotFound,
    SelectedConfigExportValidation,
    export_selected_configs,
)


router = APIRouter(
    prefix="/vpn-users/bulk",
    tags=["VPN Users - Bulk Operations"],
)


# ============================================================
# Request models
# ============================================================

class SelectedUsersRequest(BaseModel):
    vpn_user_ids: list[UUID]


# ============================================================
# Helpers
# ============================================================

def _client_ip(
    request: Request,
):

    if request.client:
        return request.client.host

    return None


def _queue_selected(
    *,
    action,
    body,
    request,
    session,
):

    try:

        return queue_selected_users_operation(
            action=action,

            vpn_user_ids=
                body.vpn_user_ids,

            actor_console_user_id=
                session.console_user_id,

            source_ip=
                _client_ip(
                    request
                ),
        )

    except BulkSelectedNotFound as exc:

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    except BulkSelectedValidation as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    except BulkSelectedConflict as exc:

        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc


# ============================================================
# Import history
# ============================================================

@router.get(
    "/imports"
)
def api_list_import_batches(

    _session=Depends(
        require_permission(
            "vpn_user.view"
        )
    ),

):

    return list_import_batches()


# ============================================================
# Download all VPN configurations from an import batch
#
# Permission:
#     peer.download_config
#
# CSRF:
#     Required.
#
# This is a state-changing operation because successful
# download consumes every included one-time configuration.
# ============================================================

@router.post(
    "/imports/{import_id}/configs/download"
)
def api_download_import_configs(

    import_id: UUID,

    request: Request,

    session=Depends(
        require_permission(
            "peer.download_config",
            csrf_protect=True,
        )
    ),

):

    try:

        result = export_import_configs(
            import_id=
                import_id,

            actor_console_user_id=
                session.console_user_id,

            source_ip=
                _client_ip(
                    request
                ),
        )

    except BulkConfigExportNotFound as exc:

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    except BulkConfigExportConflict as exc:

        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc

    except BulkConfigExportError as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Bulk VPN configuration "
                "download failed"
            ),
        ) from exc

    return Response(

        content=
            result["content"],

        media_type=
            "application/zip",

        headers={

            "Content-Disposition":
                (
                    'attachment; filename="'
                    + result["filename"]
                    + '"'
                ),

            "Cache-Control":
                (
                    "no-store, "
                    "no-cache, "
                    "must-revalidate, "
                    "private"
                ),

            "Pragma":
                "no-cache",

            "Expires":
                "0",

            "X-Content-Type-Options":
                "nosniff",

            "X-ZeroHackVPN-Exported-Users":
                str(
                    result[
                        "exported_users"
                    ]
                ),
        },
    )


# ============================================================
# Download selected VPN user configurations
#
# Permission:
#     peer.download_config
#
# CSRF:
#     Required.
#
# Successful download consumes all selected one-time
# configurations atomically.
# ============================================================

@router.post(
    "/selected/configs/download"
)
def api_download_selected_configs(

    body: SelectedUsersRequest,

    request: Request,

    session=Depends(
        require_permission(
            "peer.download_config",
            csrf_protect=True,
        )
    ),

):

    try:

        result = export_selected_configs(
            vpn_user_ids=
                body.vpn_user_ids,

            actor_console_user_id=
                session.console_user_id,

            source_ip=
                _client_ip(
                    request
                ),
        )

    except SelectedConfigExportValidation as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    except SelectedConfigExportNotFound as exc:

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    except SelectedConfigExportConflict as exc:

        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc

    except SelectedConfigExportError as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Selected VPN configuration "
                "download failed"
            ),
        ) from exc

    return Response(

        content=
            result["content"],

        media_type=
            "application/zip",

        headers={

            "Content-Disposition":
                (
                    'attachment; filename="'
                    + result["filename"]
                    + '"'
                ),

            "Cache-Control":
                (
                    "no-store, "
                    "no-cache, "
                    "must-revalidate, "
                    "private"
                ),

            "Pragma":
                "no-cache",

            "Expires":
                "0",

            "X-Content-Type-Options":
                "nosniff",

            "X-ZeroHackVPN-Exported-Users":
                str(
                    result[
                        "exported_users"
                    ]
                ),
        },
    )


# ============================================================
# Delete complete import batch
# ============================================================

@router.post(
    "/imports/{import_id}/delete",
    status_code=202,
)
def api_delete_import_batch(

    import_id: UUID,

    request: Request,

    session=Depends(
        require_permission(
            "vpn_user.bulk_delete",
            csrf_protect=True,
        )
    ),

):

    try:

        return queue_import_batch_delete(
            import_id=
                import_id,

            actor_console_user_id=
                session.console_user_id,

            source_ip=
                _client_ip(
                    request
                ),
        )

    except BulkDeleteNotFound as exc:

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    except BulkDeleteConflict as exc:

        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc


# ============================================================
# Selected users - Delete
# ============================================================

@router.post(
    "/selected/delete",
    status_code=202,
)
def api_delete_selected_users(

    body: SelectedUsersRequest,

    request: Request,

    session=Depends(
        require_permission(
            "vpn_user.bulk_delete",
            csrf_protect=True,
        )
    ),

):

    return _queue_selected(
        action="delete",
        body=body,
        request=request,
        session=session,
    )


# ============================================================
# Selected users - Disable
# ============================================================

@router.post(
    "/selected/disable",
    status_code=202,
)
def api_disable_selected_users(

    body: SelectedUsersRequest,

    request: Request,

    session=Depends(
        require_permission(
            "vpn_user.bulk_disable",
            csrf_protect=True,
        )
    ),

):

    return _queue_selected(
        action="disable",
        body=body,
        request=request,
        session=session,
    )


# ============================================================
# Selected users - Enable
# ============================================================

@router.post(
    "/selected/enable",
    status_code=202,
)
def api_enable_selected_users(

    body: SelectedUsersRequest,

    request: Request,

    session=Depends(
        require_permission(
            "vpn_user.bulk_enable",
            csrf_protect=True,
        )
    ),

):

    return _queue_selected(
        action="enable",
        body=body,
        request=request,
        session=session,
    )


# ============================================================
# Retry failed delete items
# ============================================================

@router.post(
    "/operations/{operation_id}/retry-failed",
    status_code=202,
)
def api_retry_failed_delete_operation(

    operation_id: UUID,

    request: Request,

    session=Depends(
        require_permission(
            "vpn_user.bulk_delete",
            csrf_protect=True,
        )
    ),

):

    try:

        return retry_failed_delete_operation(
            operation_id=
                operation_id,

            actor_console_user_id=
                session.console_user_id,

            source_ip=
                _client_ip(
                    request
                ),
        )

    except BulkDeleteNotFound as exc:

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    except BulkDeleteConflict as exc:

        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc


# ============================================================
# Operation status
# ============================================================

@router.get(
    "/operations/{operation_id}"
)
def api_get_bulk_operation(

    operation_id: UUID,

    _session=Depends(
        require_permission(
            "vpn_user.view"
        )
    ),

):

    try:

        return get_bulk_operation(
            operation_id
        )

    except BulkDeleteNotFound as exc:

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc


# Recovery endpoints never return job payloads, keys, configuration or raw errors.
from app.services.job_recovery import (
    get_job, retry_job, import_counts, RecoveryNotFound, RecoveryConflict, RecoveryDenied,
)


@router.get("/jobs/{job_id}")
def api_get_recovery_job(job_id: UUID, _session=Depends(require_permission("vpn_user.view"))):
    try:
        return get_job(job_id)
    except RecoveryNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/jobs/{job_id}/retry", status_code=202)
def api_retry_recovery_job(
    job_id: UUID,
    request: Request,
    session=Depends(
        require_authenticated(
            csrf_protect=True,
        )
    ),
):
    try:
        return retry_job(job_id, permissions=session.permissions,
            actor_console_user_id=session.console_user_id, source_ip=_client_ip(request))
    except RecoveryNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RecoveryConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except RecoveryDenied as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/imports/{import_id}/recovery")
def api_get_import_recovery(import_id: UUID, _session=Depends(require_permission("vpn_user.view"))):
    return import_counts(import_id)
