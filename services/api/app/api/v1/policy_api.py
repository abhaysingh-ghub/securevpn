from uuid import UUID
from fastapi import APIRouter, Body, Depends, Header, HTTPException, Request
from app.api.dependencies import require_permission
from app.services.policy_management import get_policy, queue_policy, PolicyConflict, PolicyNotFound
from app.services.single_user_contract import ValidationError

router=APIRouter(tags=['VPN User Policy'])

@router.get('/{username}/details')
def read_user_details(username:str,_session=Depends(require_permission('policy.view'))):
    from app.services.user_details import read_details,DetailsNotFound
    try:return read_details(username)
    except DetailsNotFound as exc:raise HTTPException(404,str(exc)) from exc


@router.put('/{username}/details')
def update_user_details(username:str,request:Request,payload:dict=Body(...),
    session=Depends(require_permission('policy.manage',csrf_protect=True))):
    from app.services.user_details import save_details,DetailsConflict,DetailsNotFound
    try:return save_details(username,payload,session.console_user_id,request.client.host if request.client else None)
    except ValidationError as exc:raise HTTPException(422,str(exc)) from exc
    except DetailsNotFound as exc:raise HTTPException(404,str(exc)) from exc
    except DetailsConflict as exc:raise HTTPException(409,str(exc)) from exc

@router.put('/{username}/access-expiry')
def update_access_expiry(username: str, request: Request, payload: dict=Body(...),
    session=Depends(require_permission('policy.manage',csrf_protect=True))):
    from app.services.access_expiry import save_expiry, ExpiryConflict, parse_quarterly
    from app.services.after_hours_alerts import parse_alert_setting
    from app.services.vpn_connection import parse_connection
    update_expiry = 'expires_at' in payload
    if (not payload or set(payload)-{'expires_at','access_expiry_quarterly','after_hours_alerts','vpn_connection'}
            or 'access_expiry_quarterly' in payload and not update_expiry):
        raise HTTPException(422,'Supply expiry, after-hours alerts, or VPN Connection settings')
    try:
        if 'access_expiry_quarterly' in payload: parse_quarterly(payload['access_expiry_quarterly'])
        alerts = parse_alert_setting(payload['after_hours_alerts']) if 'after_hours_alerts' in payload else None
        vpn_connection = parse_connection(payload['vpn_connection']) if 'vpn_connection' in payload else None
        return save_expiry(username,payload.get('expires_at'),session.console_user_id,
            request.client.host if request.client else None,quarterly=payload.get('access_expiry_quarterly'),
            update_expiry=update_expiry,alerts=alerts,vpn_connection=vpn_connection)
    except ValidationError as exc: raise HTTPException(422,str(exc)) from exc
    except ExpiryConflict as exc: raise HTTPException(409,str(exc)) from exc


@router.get('/{username}/policy')
def read_policy(username: str, _session=Depends(require_permission('policy.view'))):
    try: return get_policy(username)
    except PolicyNotFound as exc: raise HTTPException(status_code=404,detail=str(exc)) from exc
    except PolicyConflict as exc: raise HTTPException(status_code=409,detail=str(exc)) from exc

@router.put('/{username}/policy',status_code=202)
def save_policy(username: str, request: Request, payload: dict=Body(...),
    idempotency_key: UUID=Header(...,alias='Idempotency-Key'),
    session=Depends(require_permission('policy.manage',csrf_protect=True))):
    try: return queue_policy(username,payload,idempotency_key,session.console_user_id,
        request.client.host if request.client else None)
    except PolicyNotFound as exc: raise HTTPException(status_code=404,detail=str(exc)) from exc
    except PolicyConflict as exc: raise HTTPException(status_code=409,detail=str(exc)) from exc
    except ValidationError as exc: raise HTTPException(status_code=422,detail=str(exc)) from exc
