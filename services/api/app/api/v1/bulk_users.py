from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    UploadFile,
)

from fastapi.responses import Response

from pydantic import BaseModel

from app.api.dependencies import (
    require_permission,
)

from app.services.bulk_create import (
    BulkCreateError,
    BulkImportNotFound,
    queue_bulk_creation,
)

from app.services.bulk_users import (
    BulkValidationError,
    CSV_TEMPLATE,
    validate_csv_bytes,
)


router = APIRouter(
    prefix="/vpn-users/bulk",
    tags=["VPN Users - Bulk"],
)


# ============================================================
# Request Models
# ============================================================

class BulkCreateRequest(BaseModel):
    import_id: UUID


# ============================================================
# Download Bulk User CSV Template
#
# Permission:
#     vpn_user.bulk_create
#
# CSRF:
#     Not required because this operation does not change
#     server-side state.
# ============================================================

@router.get("/template")
def download_bulk_user_template(
    _session=Depends(
        require_permission(
            "vpn_user.bulk_create"
        )
    ),
):

    headers = {
        "Content-Disposition":
            'attachment; filename="Wireguard_Client_Creation_Sheet.csv"',

        "Cache-Control":
            "no-store",

        "X-Content-Type-Options":
            "nosniff",
    }

    return Response(
        content=
            CSV_TEMPLATE.encode(
                "utf-8"
            ),

        media_type=
            "text/csv; charset=utf-8",

        headers=
            headers,
    )


# ============================================================
# Validate Uploaded Bulk User CSV
#
# Permission:
#     vpn_user.bulk_create
#
# CSRF:
#     Required.
#
# Validation may create/import temporary database state,
# therefore it is treated as a state-changing operation.
# ============================================================

@router.post("/validate")
async def validate_bulk_user_csv(

    file: UploadFile = File(...),

    _session=Depends(
        require_permission(
            "vpn_user.bulk_create",
            csrf_protect=True,
        )
    ),

):

    filename = (
        file.filename or ""
    )

    try:

        file_bytes = (
            await file.read()
        )

        result = validate_csv_bytes(
            file_bytes=
                file_bytes,

            original_filename=
                filename,
        )

        return result

    except BulkValidationError as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    finally:

        await file.close()


# ============================================================
# Queue Validated Bulk Import for Provisioning
#
# Permission:
#     vpn_user.bulk_create
#
# CSRF:
#     Required.
# ============================================================

@router.post(
    "/create",
    status_code=202,
)
def create_bulk_users(

    request: BulkCreateRequest,

    _session=Depends(
        require_permission(
            "vpn_user.bulk_create",
            csrf_protect=True,
        )
    ),

):

    try:

        return queue_bulk_creation(
            import_id=
                str(
                    request.import_id
                )
        )

    except BulkImportNotFound as exc:

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    except BulkCreateError as exc:

        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc
