from typing import Literal
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    Query,
    HTTPException,
)

from app.api.dependencies import (
    require_permission,
)

from app.services.vpn_user_listing import (
    list_vpn_users,
)
from app.services.live_metrics import endpoint_history
from app.services.daily_usage import daily_usage


router = APIRouter(
    prefix="/vpn-users",
    tags=["VPN Users"],
)


@router.get('/{user_id}/daily-usage')
def api_daily_usage(user_id: UUID,_session=Depends(require_permission('vpn_user.view'))):
    result=daily_usage(str(user_id))
    if result is None:
        raise HTTPException(status_code=404,detail='VPN user not found')
    return result


@router.get('/{user_id}/endpoint-history')
def api_endpoint_history(user_id: UUID, limit: int = Query(50,ge=1,le=100),
                         before_id: int | None = Query(None,ge=1),
                         _session=Depends(require_permission('vpn_user.view'))):
    result=endpoint_history(str(user_id),limit,before_id)
    if result is None:
        raise HTTPException(status_code=404,detail='VPN user not found')
    return result


@router.get("")
def api_list_vpn_users(
    search: str | None = Query(
        default=None,
        max_length=128,
    ),

    status: (
        Literal[
            "active",
            "disabled",
        ]
        | None
    ) = Query(
        default=None,
    ),

    limit: int = Query(
        default=50,
        ge=1,
        le=100,
    ),

    offset: int = Query(
        default=0,
        ge=0,
    ),

    _session=Depends(
        require_permission(
            "vpn_user.view"
        )
    ),
):
    """
    Return current VPN users for the
    authenticated management console.

    Read-only endpoint.
    CSRF protection is not required for GET.
    """

    return list_vpn_users(
        search=search,
        status=status,
        limit=limit,
        offset=offset,
    )

# D1-D2 single-user creation
from app.api.v1.single_user_api import router as single_user_create_router
router.include_router(single_user_create_router)

from app.api.v1.policy_api import router as policy_router
router.include_router(policy_router)
