from uuid import UUID
from fastapi import APIRouter, Body, Depends, Header, HTTPException, Request, Response
from app.api.dependencies import require_permission
from app.services.mail_jobs import ensure_mail_ready, queue_selected_mail, mail_job_status, MailConflict
from app.services.mail_transport import MailConfigurationError

router = APIRouter(tags=['VPN mail delivery'])


@router.get('/mail/capability')
def mail_capability(response: Response, _session=Depends(require_permission('vpn_user.view'))):
    response.headers['Cache-Control'] = 'no-store'
    try:
        ensure_mail_ready()
        return {'enabled': True, 'sender': 'support@example.invalid', 'max_users': 50}
    except MailConfigurationError:
        return {'enabled': False, 'sender': 'support@example.invalid', 'max_users': 50}


@router.post('/mail/send', status_code=202)
def send_selected(request: Request, response: Response, payload: dict = Body(...),
                  idempotency_key: UUID = Header(..., alias='Idempotency-Key'),
                  session=Depends(require_permission('peer.download_config', csrf_protect=True))):
    response.headers['Cache-Control'] = 'no-store'
    ids = payload.get('user_ids')
    if set(payload) != {'user_ids'} or not isinstance(ids,list) or not 1 <= len(ids) <= 50:
        raise HTTPException(422,'Select 1–50 VPN users')
    try:
        return queue_selected_mail(user_ids=ids,actor_id=session.console_user_id,request_id=idempotency_key,
                                   source_ip=request.client.host if request.client else None)
    except (ValueError,TypeError):
        raise HTTPException(422,'Invalid VPN user IDs') from None
    except MailConfigurationError:
        raise HTTPException(503,'Mail configuration or a selected user email is unavailable or invalid') from None
    except MailConflict as exc:
        raise HTTPException(409,str(exc)) from exc


@router.get('/mail/jobs/{job_id}')
def get_mail_job(job_id: UUID, response: Response, _session=Depends(require_permission('peer.download_config'))):
    response.headers['Cache-Control'] = 'no-store'
    result = mail_job_status(job_id)
    if result is None:
        raise HTTPException(404,'Mail job not found')
    return result
