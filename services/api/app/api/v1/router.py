from fastapi import APIRouter

from app.api.v1.admin import (
    router as admin_router,
)

from app.api.v1.auth import (
    router as auth_router,
)

from app.api.v1.health import (
    router as health_router,
)

from app.api.v1.meta import (
    router as meta_router,
)

from app.api.v1.bulk_users import (
    router as bulk_users_router,
)



from app.api.v1.bulk_operations import (
    router as bulk_operations_router,
)

from app.api.v1.vpn_users import (
    router as vpn_users_router,
)

from app.api.v1.vpn_configs import (
    router as vpn_configs_router,
)


from app.api.v1.dashboard import (
    router as dashboard_router,
)

api_router = APIRouter()

from app.api.v1.contributors import router as contributors_router
api_router.include_router(contributors_router)

from app.api.v1.bulk_csv_api import router as bulk_csv_router
api_router.include_router(bulk_csv_router)

api_router.include_router(dashboard_router)


api_router.include_router(
    health_router
)

api_router.include_router(
    meta_router
)

api_router.include_router(
    auth_router
)

api_router.include_router(
    admin_router
)

api_router.include_router(
    bulk_users_router
)


api_router.include_router(
    vpn_users_router
)



api_router.include_router(
    bulk_operations_router
)

api_router.include_router(
    vpn_configs_router
)
