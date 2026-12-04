"""Edit user contact metadata independently of VPN policy and credentials."""
from app.db import get_connection
from app.services.admin_common import audit_event
from app.services.job_lock import lock_lifecycle
from app.services.single_user_contract import ValidationError
from app.services.mail_transport import mailbox,MailConfigurationError


class DetailsConflict(Exception):
    pass


class DetailsNotFound(Exception):
    pass


def optional_text(value,maximum,label):
    if value is None:return None
    if not isinstance(value,str) or len(value)>maximum or any(ord(c)<32 or ord(c)==127 for c in value):
        raise ValidationError(f'Invalid {label}')
    return value.strip() or None


def read_details(username):
    with get_connection() as c:
        row=c.execute('''SELECT username,display_name AS actual_name,NULLIF(email_id,'NA') AS email_id,NULLIF(notes,'NA') AS remarks_tags FROM zvpn.vpn_users
            WHERE lower(username)=lower(%s) AND deleted_at IS NULL AND status IN ('active','disabled')''',(username,)).fetchone()
        if not row:raise DetailsNotFound('VPN user was not found')
        return dict(row)


def save_details(username,payload,actor,source_ip=None):
    required={'actual_name','email_id','expected_actual_name','expected_email_id'}
    if not isinstance(payload,dict) or set(payload) not in (required,required|{'remarks_tags','expected_remarks_tags'}):
        raise ValidationError('Supply Actual Name, Email ID and their original values')
    edit_tags='remarks_tags' in payload
    tags=None
    if edit_tags:
        value=payload['remarks_tags']
        if value is not None and (not isinstance(value,str) or len(value)>4096 or
                any((ord(c)<32 and c not in '\r\n\t') or ord(c)==127 for c in value)):
            raise ValidationError('Invalid Remarks/Tags')
        tags=(value or '').strip() or None
        expected=payload['expected_remarks_tags']
        if expected is not None and (not isinstance(expected,str) or len(expected)>4096):
            raise ValidationError('Invalid original Remarks/Tags')
    name=optional_text(payload['actual_name'],128,'Actual Name')
    email=optional_text(payload['email_id'],254,'Email ID')
    if email:
        try:mailbox(email)
        except MailConfigurationError as exc:raise ValidationError('Enter a valid single Email ID or leave it blank') from exc
    for key,maximum in [('expected_actual_name',128),('expected_email_id',254)]:
        if payload[key] is not None and (not isinstance(payload[key],str) or len(payload[key])>maximum):
            raise ValidationError('Invalid original user details')
    with get_connection() as c,c.transaction(),c.cursor() as cursor:
        lock_lifecycle(cursor,DetailsConflict)
        cursor.execute('''SELECT id,username,display_name AS actual_name,NULLIF(email_id,'NA') AS email_id,NULLIF(notes,'NA') AS remarks_tags FROM zvpn.vpn_users
            WHERE lower(username)=lower(%s) AND deleted_at IS NULL AND status IN ('active','disabled') FOR UPDATE''',(username,))
        row=cursor.fetchone()
        if not row:raise DetailsNotFound('VPN user was not found')
        if ((row['actual_name'],row['email_id'])!=(payload['expected_actual_name'],payload['expected_email_id']) or
                (edit_tags and row['remarks_tags']!=payload['expected_remarks_tags'])):
            raise DetailsConflict('User details changed since this editor was loaded. Reload User Details before saving.')
        cursor.execute('''SELECT id FROM zvpn.controller_jobs WHERE status IN ('pending','running') AND
            ((resource_type='vpn_user' AND resource_id=%s) OR
             (resource_type='vpn_peer' AND resource_id IN (SELECT id FROM zvpn.vpn_peers WHERE vpn_user_id=%s))) LIMIT 1''',(row['id'],row['id']))
        if cursor.fetchone():raise DetailsConflict('A user operation is in progress. Wait before saving user details.')
        changed=(row['actual_name'],row['email_id'])!=(name,email) or (edit_tags and row['remarks_tags']!=tags)
        if changed:
            cursor.execute('UPDATE zvpn.vpn_users SET display_name=%s,email_id=%s,notes=CASE WHEN %s THEN %s ELSE notes END WHERE id=%s',
                (name,email or 'NA',edit_tags,tags,row['id']))
            audit_event(cursor,actor_console_user_id=actor,action='vpn_user.details.updated',resource_type='vpn_user',
                resource_id=row['id'],source_ip=source_ip,
                old_values={'actual_name':row['actual_name'],'email_id':row['email_id'],**({'remarks_tags':row['remarks_tags']} if edit_tags else {})},
                new_values={'actual_name':name,'email_id':email,**({'remarks_tags':tags} if edit_tags else {})})
        return {'username':row['username'],'actual_name':name,'email_id':email,'remarks_tags':tags if edit_tags else row['remarks_tags'],'changed':changed}
