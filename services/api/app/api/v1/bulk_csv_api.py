import csv
import io
from urllib.parse import quote
from uuid import UUID
from fastapi import APIRouter,Body,Depends,File,HTTPException,Request,UploadFile
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool
from app.api.dependencies import require_permission,require_authenticated
from app.services import bulk_csv as service
from app.services.bulk_csv_contract import CsvValidationError,MAX_BYTES,HEADERS
from app.services.mail_transport import MailConfigurationError

router=APIRouter(prefix='/bulk-imports',tags=['Bulk CSV Dashboard'])


def check_error(function,*args,**kwargs):
    try:return function(*args,**kwargs)
    except service.BatchConflict as exc:raise HTTPException(409,str(exc)) from exc
    except MailConfigurationError:raise HTTPException(503,'Mail delivery is currently unavailable') from None


def file_response(content,filename,media):
    return Response(content,media_type=media,headers={'Content-Disposition':"attachment; filename*=UTF-8''"+quote(filename,safe=''),
        'Cache-Control':'no-store, private','X-Content-Type-Options':'nosniff'})


@router.get('/metadata')
def metadata(_session=Depends(require_permission('vpn_user.view'))):
    try:
        data=list(csv.reader(io.StringIO(service.template_bytes().decode('utf-8-sig'))))
    except (OSError,UnicodeError,csv.Error):raise HTTPException(503,'The CSV template is unavailable') from None
    return {'headers':HEADERS,'sample':data[1:4],'maximum':5000,'mail_batch_size':5,'mail_interval_seconds':30}


@router.get('/template')
def template(_session=Depends(require_permission('vpn_user.view'))):
    try:return file_response(service.template_bytes(),'ZerohackVPN_Client_Creation_Sheet.csv','text/csv')
    except OSError:raise HTTPException(503,'The CSV template is unavailable') from None


@router.post('/upload')
async def upload(file:UploadFile=File(...),session=Depends(require_authenticated(csrf_protect=True))):
    if not {'vpn_user.bulk_create','vpn_user.bulk_delete'}&set(session.permissions):raise HTTPException(403,'Bulk upload permission is required')
    try:
        content=await file.read(MAX_BYTES+1)
        return await run_in_threadpool(service.upload_csv,content,file.filename or '',session.console_user_id)
    except CsvValidationError as exc:
        raise HTTPException(422,{'message':str(exc),'errors':exc.errors,'total':exc.total,'maximum':5000}) from exc
    finally:await file.close()


@router.post('/batches/{batch_id}/submit',status_code=202)
def submit(batch_id:UUID,request:Request,payload:dict=Body(...),session=Depends(require_authenticated(csrf_protect=True))):
    action=payload.get('action');send_mail=payload.get('send_mail',False)
    if action not in ('create','delete') or type(send_mail)is not bool or set(payload)-{'action','send_mail','confirm_count'}:
        raise HTTPException(422,'Choose Create or Delete with a valid mail choice')
    permission='vpn_user.bulk_create' if action=='create' else 'vpn_user.bulk_delete'
    require_permission(permission,csrf_protect=True)(request)
    if action=='create' and send_mail:require_permission('peer.download_config',csrf_protect=True)(request)
    if action=='delete':
        batch=check_error(service.batch_detail,batch_id)['batch']
        if type(payload.get('confirm_count'))is not int or payload['confirm_count']!=batch['total']:
            raise HTTPException(422,'Confirm the exact number of users before deleting')
        send_mail=False
    return check_error(service.begin_batch,batch_id,action,send_mail,session.console_user_id)


@router.get('/batches')
def history(offset:int=0,_session=Depends(require_permission('vpn_user.view'))):
    if offset<0:raise HTTPException(422,'Invalid offset')
    return {'items':service.list_batches(offset)}


@router.get('/batches/{batch_id}')
def details(batch_id:UUID,offset:int=0,_session=Depends(require_permission('vpn_user.view'))):
    if offset<0:raise HTTPException(422,'Invalid offset')
    return check_error(service.batch_detail,batch_id,offset)


@router.get('/batches/{batch_id}/csv')
def filled_csv(batch_id:UUID,_session=Depends(require_permission('vpn_user.view'))):
    content,name=check_error(service.batch_csv,batch_id)
    return file_response(content,name,'text/csv')


@router.get('/batches/{batch_id}/results')
def results_csv(batch_id:UUID,_session=Depends(require_permission('vpn_user.view'))):
    content,name=check_error(service.batch_csv,batch_id,True)
    return file_response(content,name,'text/csv')


@router.post('/batches/{batch_id}/zip')
def configs_zip(batch_id:UUID,session=Depends(require_permission('peer.download_config',csrf_protect=True))):
    content,name=check_error(service.batch_zip,batch_id,session.console_user_id)
    return file_response(content,name,'application/zip')


@router.post('/batches/{batch_id}/mail-pause')
def pause(batch_id:UUID,payload:dict=Body(...),session=Depends(require_permission('peer.download_config',csrf_protect=True))):
    if set(payload)!={'paused'} or type(payload['paused'])is not bool:raise HTTPException(422,'Provide paused: true or false')
    check_error(service.set_mail_paused,batch_id,payload['paused'],session.console_user_id)
    return {'paused':payload['paused']}
