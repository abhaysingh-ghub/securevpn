"""Persistent display names, separate from VPN users and console accounts."""
import unicodedata
from uuid import UUID
from psycopg.errors import UniqueViolation
from app.db import get_connection
from app.services.admin_common import audit_event


class ContributorValidation(ValueError):pass
class ContributorConflict(Exception):pass


def valid_name(value):
    if not isinstance(value,str) or len(value)>128 or any(unicodedata.category(c).startswith('C') for c in value):
        raise ContributorValidation('Enter a contributor name of 1–128 characters without control characters.')
    name=' '.join(unicodedata.normalize('NFC',value).split())
    if not name:raise ContributorValidation('Enter a contributor name.')
    return name


def list_contributors():
    with get_connection() as c:
        rows=c.execute('SELECT id,name,initials FROM zvpn.contributors WHERE deleted_at IS NULL ORDER BY position,id').fetchall()
    return {'items':[dict(row,id=str(row['id'])) for row in rows]}


def add_contributor(name,actor,source_ip=None):
    name=valid_name(name)
    parts=name.split()
    initials=(parts[0][0]+(parts[-1][0] if len(parts)>1 else '')).upper()[:4]
    try:
        with get_connection() as c,c.transaction(),c.cursor() as cursor:
            cursor.execute('INSERT INTO zvpn.contributors(name,initials,created_by) VALUES (%s,%s,%s) RETURNING id,name,initials',
                (name,initials,actor))
            row=cursor.fetchone()
            audit_event(cursor,actor_console_user_id=actor,action='contributor.created',resource_type='contributor',
                resource_id=row['id'],source_ip=source_ip,new_values={'name':name})
            return dict(row,id=str(row['id']))
    except UniqueViolation as exc:
        raise ContributorConflict('This contributor is already in the list.') from exc


def remove_contributors(ids,actor,source_ip=None):
    if not isinstance(ids,list) or not 1<=len(ids)<=1000:
        raise ContributorValidation('Select between 1 and 1000 contributors.')
    try:
        selected=[UUID(str(value)) for value in ids]
    except (ValueError,TypeError,AttributeError) as exc:
        raise ContributorValidation('Invalid contributor selection.') from exc
    if len(set(selected))!=len(selected):raise ContributorValidation('Select each contributor only once.')
    with get_connection() as c,c.transaction(),c.cursor() as cursor:
        # Stable lock order allows overlapping selections without deadlocks.
        cursor.execute('SELECT id,name FROM zvpn.contributors WHERE id=ANY(%s) AND deleted_at IS NULL ORDER BY id FOR UPDATE',(selected,))
        rows=cursor.fetchall()
        if len(rows)!=len(selected):
            raise ContributorConflict('The contributors list changed. Reload it and select the names again.')
        cursor.execute('UPDATE zvpn.contributors SET deleted_at=now(),deleted_by=%s WHERE id=ANY(%s)',(actor,selected))
        for row in rows:
            audit_event(cursor,actor_console_user_id=actor,action='contributor.removed',resource_type='contributor',
                resource_id=row['id'],source_ip=source_ip,old_values={'name':row['name']})
    return {'removed':len(rows)}
