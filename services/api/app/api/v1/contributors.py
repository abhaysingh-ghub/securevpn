from fastapi import APIRouter,Body,Depends,HTTPException,Request
from app.api.dependencies import require_authenticated,require_permission
from app.services import contributors as service

router=APIRouter(prefix='/contributors',tags=['Contributors'])


def checked(function,*args):
    try:return function(*args)
    except service.ContributorValidation as exc:raise HTTPException(422,str(exc)) from exc
    except service.ContributorConflict as exc:raise HTTPException(409,str(exc)) from exc


@router.get('')
def list_names(_session=Depends(require_authenticated())):
    return service.list_contributors()


@router.post('',status_code=201)
def add_name(request:Request,payload:dict=Body(...),session=Depends(require_permission('console_user.manage',csrf_protect=True))):
    if set(payload)!={'name'}:raise HTTPException(422,'Supply only the contributor name.')
    return checked(service.add_contributor,payload['name'],session.console_user_id,request.client.host if request.client else None)


@router.post('/remove')
def remove_names(request:Request,payload:dict=Body(...),session=Depends(require_permission('console_user.manage',csrf_protect=True))):
    if set(payload)!={'ids'}:raise HTTPException(422,'Supply the selected contributor IDs.')
    return checked(service.remove_contributors,payload['ids'],session.console_user_id,request.client.host if request.client else None)
