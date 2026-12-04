"""Authenticated, CSRF-protected single-user queue endpoint."""
from uuid import UUID
from fastapi import APIRouter, Body, Depends, Header, HTTPException, Request, Response
from app.api.dependencies import require_permission
from app.services.single_user_create import Conflict, queue_single_user
from app.services.single_user_contract import ValidationError
from app.services.mail_transport import MailConfigurationError
from app.api.v1.mail_api import router as mail_router

router = APIRouter(tags=["VPN Users - Single Creation"])
router.include_router(mail_router)


@router.get("/next-available-ip")
def get_next_available_ip(response: Response,
        _session=Depends(require_permission("vpn_user.bulk_create"))):
    from app.services.next_vpn_ip import next_available_vpn_ip
    from app.services.vpn_connection import failover_endpoint
    from app.db import get_connection
    response.headers["Cache-Control"] = "no-store"
    with get_connection() as connection:
        rows = connection.execute("""SELECT setting_key,setting_value FROM zvpn.system_settings
            WHERE setting_key IN ('vpn.public_endpoint','vpn.default_allowed_ips')""").fetchall()
    defaults = {row['setting_key']: row['setting_value'] for row in rows}
    return dict(next_available_vpn_ip(), failover_endpoint=failover_endpoint(),
                direct_endpoint=defaults['vpn.public_endpoint'], default_allowed_ips=defaults['vpn.default_allowed_ips'])


@router.post("/create", status_code=202)
def create_single_user(request: Request, response: Response,
        payload: dict = Body(...),
        idempotency_key: UUID = Header(..., alias="Idempotency-Key"),
        session=Depends(require_permission("vpn_user.bulk_create", csrf_protect=True))):
    # Reuse the existing creation permission; do not invent an unseeded RBAC code.
    send_email = payload.get('send_email', False)
    if type(send_email) is not bool:
        raise HTTPException(422, 'send_email must be true or false')
    if send_email:
        require_permission('peer.download_config', csrf_protect=True)(request)
    creation_payload = {key: value for key, value in payload.items() if key != 'send_email'}
    try:
        result = queue_single_user(actor_console_user_id=session.console_user_id,
            request_id=idempotency_key, payload=creation_payload, send_email=send_email,
            source_ip=request.client.host if request.client else None)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Conflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except MailConfigurationError:
        raise HTTPException(422, 'Mail delivery requires a configured service and a valid user email address') from None
    if result["idempotent"]:
        response.status_code = 200
    response.headers["Cache-Control"] = "no-store"
    return result
