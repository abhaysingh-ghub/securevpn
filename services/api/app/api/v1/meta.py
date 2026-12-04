from datetime import (
    datetime,
    timezone,
)

from fastapi import (
    APIRouter,
    Depends,
    Request,
)

from app.api.dependencies import (
    current_session,
)

from app.services.ui_capabilities import (
    get_ui_capabilities,
)


router = APIRouter(
    prefix="/meta",
    tags=["UI Metadata"],
)


@router.get(
    "/capabilities"
)
def api_get_ui_capabilities(
    request: Request,

    _session=Depends(
        current_session
    ),
):
    """
    Return authenticated frontend capability metadata.

    This endpoint is read-only and does not require CSRF.
    """

    result = get_ui_capabilities(
        api_version=
            request.app.version,
    )

    result["server_time_utc"] = (
        datetime.now(
            timezone.utc
        ).isoformat()
    )

    return result
