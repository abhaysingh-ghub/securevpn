from fastapi import (
    APIRouter,
    Depends,
    Query,
)

from app.api.dependencies import (
    require_permission,
)

from app.services.dashboard_summary import (
    get_dashboard_summary,
)

from app.services.dashboard_activity import (
    get_recent_activity,
)


router = APIRouter(
    prefix="/dashboard",
    tags=["Dashboard"],
)


@router.get("/infrastructure")
def api_get_infrastructure(_session=Depends(require_permission("vpn_user.view"))):
    from app.services.infrastructure import get_infrastructure
    return get_infrastructure()


@router.get("/summary")
def api_get_dashboard_summary(
    _session=Depends(
        require_permission(
            "vpn_user.view"
        )
    ),
):
    """
    Return authenticated Dashboard KPI summary.

    This endpoint is read-only and does not require CSRF.
    """

    return get_dashboard_summary()

@router.get("/recent-activity")
def api_get_recent_activity(
    limit: int = Query(
        default=8,
        ge=1,
        le=20,
    ),

    _session=Depends(
        require_permission(
            "audit.view"
        )
    ),
):
    """
    Return a sanitized recent administrative activity feed.

    Read-only endpoint.
    CSRF is not required for GET requests.
    """

    return get_recent_activity(
        limit=limit,
    )
