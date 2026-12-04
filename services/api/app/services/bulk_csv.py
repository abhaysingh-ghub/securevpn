"""Durable CSV batches using the proven single-user and lifecycle queues."""
import csv
import hashlib
import io
import ipaddress
import os
from pathlib import Path
from uuid import UUID
import zipfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.types.json import Jsonb
from app.db import get_connection
from app.services.admin_common import audit_event
from app.services.bulk_csv_contract import parse_file,HEADERS,LEGACY_HEADERS,CsvValidationError
from app.services.vpn_connection import failover_endpoint
from app.services.credential_delivery import load_master_key,credential_aad
from app.services.job_lock import lock_lifecycle


class BatchConflict(Exception):pass


def template_bytes():
    path = Path(os.getenv('VPN_BULK_TEMPLATE','/run/bulk-template/ZerohackVPN_Client_Creation_Sheet.csv'))
    with path.open(encoding='utf-8-sig', newline='') as source:
        rows = list(csv.reader(source))
    if not rows or rows[0] != LEGACY_HEADERS or any(len(row) != len(LEGACY_HEADERS) for row in rows[1:] if row):
        raise OSError('Unexpected source CSV template')
    output = io.StringIO(newline='')
    writer = csv.writer(output)
    writer.writerow(HEADERS)
    writer.writerows([*row[:-1], 'Direct', row[-1]] for row in rows[1:] if row)
    return ('\ufeff' + output.getvalue()).encode('utf-8')


def upload_csv(content,filename,actor_id):
    rows=parse_file(content,filename)
    if any(row['payload'].get('vpn_connection') == 'failover' for row in rows) and failover_endpoint() is None:
        raise CsvValidationError(['The Azure relay endpoint is not configured.'], len(rows))
    safe_name=filename.replace('\\','/').split('/')[-1][:200]
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""INSERT INTO zvpn.bulk_csv_batches(actor_id,filename,file_sha256,original_csv,total)
                VALUES (%s,%s,%s,%s,%s) RETURNING id""",(actor_id,safe_name,hashlib.sha256(content).hexdigest(),content,len(rows)))
            batch_id=cursor.fetchone()['id']
            cursor.executemany("""INSERT INTO zvpn.bulk_csv_rows
                (batch_id,row_number,original_fields,payload,username,ip_address) VALUES (%s,%s,%s,%s,%s,%s::inet)""",
                [(batch_id,row['number'],Jsonb(row['fields']),Jsonb(row['payload']),row['username'],row['ip_address']) for row in rows])
            audit_event(cursor,actor_console_user_id=actor_id,action='vpn_user.bulk_csv.validated',
                        resource_type='bulk_csv_batch',resource_id=batch_id,details={'total_users':len(rows)})
    return {'id':str(batch_id),'total':len(rows),'maximum':5000,'errors':[]}


def pool_check(cursor,rows):
    cursor.execute("""SELECT vpn_cidr::text,host(server_ip) server_ip,host(first_assignable) first_ip,
        host(last_assignable) last_ip FROM zvpn.ip_pools WHERE pool_name='primary-wireguard-pool' AND enabled=true""")
    pool=cursor.fetchone()
    if not pool:raise BatchConflict('The primary VPN IP pool is unavailable.')
    network=ipaddress.ip_network(pool['vpn_cidr'])
    for row in rows:
        address=ipaddress.ip_address(row['ip'])
        if (address not in network or address in (network.network_address,network.broadcast_address)
            or str(address)==pool['server_ip'] or not ipaddress.ip_address(pool['first_ip'])<=address<=ipaddress.ip_address(pool['last_ip'])):
            raise BatchConflict(f"Row {row['row_number']}: VPN IP is outside the assignable pool.")


def deletion_matches(cursor,rows):
    cursor.execute("""SELECT u.id,lower(u.username) username,host(a.ip_address) ip
        FROM zvpn.vpn_users u JOIN zvpn.vpn_peers p ON p.vpn_user_id=u.id AND p.deleted_at IS NULL
        JOIN zvpn.vpn_ip_allocations a ON a.peer_id=p.id AND a.status='active'
        WHERE u.deleted_at IS NULL AND u.status<>'deleted' AND lower(u.username)=ANY(%s) FOR UPDATE OF u,p,a""",
        ([r['username'].lower() for r in rows],))
    found={row['username']:row for row in cursor.fetchall()}
    matched=[];missing=0;mismatch=0
    for row in rows:
        user=found.get(row['username'].lower())
        if not user:missing+=1
        elif user['ip']!=row['ip']:mismatch+=1
        else:matched.append((user['id'],row['id']))
    if not matched and not mismatch:
        raise BatchConflict('For this CSV, no data is available for deletion. You must create the users first.')
    if missing or mismatch:
        raise BatchConflict(f'Deletion blocked. Matched: {len(matched)}; missing: {missing}; username/IP mismatches: {mismatch}. Review the CSV before deleting.')
    return matched


def begin_batch(batch_id,action,send_mail,actor_id):
    if action not in ('create','delete'):raise BatchConflict('Choose Create or Delete.')
    if action=='create' and send_mail:
        from app.services.mail_jobs import ensure_mail_ready
        ensure_mail_ready()
    with get_connection() as connection:
        with connection.cursor() as cursor:
            lock_lifecycle(cursor,BatchConflict)
            cursor.execute('SELECT * FROM zvpn.bulk_csv_batches WHERE id=%s FOR UPDATE',(batch_id,))
            batch=cursor.fetchone()
            if not batch:raise BatchConflict('The uploaded batch was not found.')
            if str(batch['actor_id'])!=str(actor_id):raise BatchConflict('Only the uploading administrator can submit this file.')
            if batch['action']:
                if batch['action']==action and batch['send_mail']==send_mail:return {'id':str(batch_id),'status':batch['status']}
                raise BatchConflict('This file was already submitted. Upload it again for a different operation.')
            cursor.execute('SELECT id,row_number,username,host(ip_address) ip,payload FROM zvpn.bulk_csv_rows WHERE batch_id=%s ORDER BY row_number FOR UPDATE',(batch_id,))
            rows=cursor.fetchall()
            if len(rows)!=batch['total']:raise BatchConflict('Stored row count does not match the uploaded file.')
            if action=='create':
                pool_check(cursor,rows)
                cursor.execute("SELECT count(*) n FROM zvpn.vpn_users WHERE deleted_at IS NULL AND lower(username)=ANY(%s)",([r['username'].lower() for r in rows],))
                usernames=cursor.fetchone()['n']
                cursor.execute("SELECT count(*) n FROM zvpn.vpn_ip_allocations WHERE status='active' AND ip_address=ANY(%s::inet[])",([r['ip'] for r in rows],))
                ips=cursor.fetchone()['n']
                if usernames or ips:raise BatchConflict(f'Creation blocked: {usernames} usernames and {ips} VPN IPs are already in use. No users were queued.')
            else:
                matched=deletion_matches(cursor,rows)
                user_ids=[value[0] for value in matched]
                cursor.execute("SELECT count(*) n FROM zvpn.mail_delivery_jobs WHERE vpn_user_id=ANY(%s::uuid[]) AND status='sending'",(user_ids,))
                if cursor.fetchone()['n']:raise BatchConflict('Mail is being submitted for a selected user. Wait for its result before deleting.')
                cursor.executemany('UPDATE zvpn.bulk_csv_rows SET user_id=%s WHERE id=%s',matched)
                cursor.execute("""UPDATE zvpn.mail_delivery_jobs SET status='cancelled',detail='Cancelled before bulk deletion',updated_at=now()
                    WHERE vpn_user_id=ANY(%s::uuid[]) AND status IN ('queued','waiting_provisioning')""",(user_ids,))
            cursor.execute("UPDATE zvpn.bulk_csv_batches SET action=%s,send_mail=%s,status='queued',updated_at=now() WHERE id=%s",(action,send_mail,batch_id))
            audit_event(cursor,actor_console_user_id=actor_id,action=f'vpn_user.bulk_csv.{action}.queued',resource_type='bulk_csv_batch',resource_id=batch_id,details={'total_users':len(rows),'send_mail':send_mail})
    return {'id':str(batch_id),'status':'queued'}


SUMMARY="""SELECT b.id,b.filename,b.total,b.action,b.status,b.send_mail,b.mail_paused,b.detail,b.created_at,
 (SELECT count(*) FROM zvpn.bulk_csv_rows r JOIN zvpn.controller_jobs j ON j.id=r.provision_job_id WHERE r.batch_id=b.id AND j.status='success') created,
 (SELECT count(*) FROM zvpn.bulk_csv_rows r LEFT JOIN zvpn.controller_jobs j ON j.id=r.provision_job_id WHERE r.batch_id=b.id AND (r.state='failed' OR j.status IN ('failed','cancelled'))) failed,
 (SELECT count(*) FROM zvpn.bulk_csv_rows r JOIN zvpn.vpn_users u ON u.id=r.user_id WHERE r.batch_id=b.id AND u.deleted_at IS NOT NULL) deleted,
 (SELECT count(*) FROM zvpn.bulk_config_archive a JOIN zvpn.vpn_users u ON u.id=a.user_id AND u.deleted_at IS NULL AND u.status='active'
  JOIN zvpn.vpn_peers p ON p.id=a.peer_id AND p.deleted_at IS NULL AND p.desired_state='enabled' AND p.credential_version=a.credential_version WHERE a.batch_id=b.id) configs,
 (SELECT count(*) FROM zvpn.bulk_csv_rows r WHERE r.batch_id=b.id AND coalesce(r.payload->>'email_id','')='') no_email,
 (SELECT count(*) FROM zvpn.mail_delivery_jobs m WHERE m.bulk_batch_id=b.id) mail_total,
 (SELECT count(*) FROM zvpn.mail_delivery_jobs m WHERE m.bulk_batch_id=b.id AND m.status='accepted') mail_accepted,
 (SELECT count(*) FROM zvpn.mail_delivery_jobs m WHERE m.bulk_batch_id=b.id AND m.status='failed') mail_failed,
 (SELECT count(*) FROM zvpn.mail_delivery_jobs m WHERE m.bulk_batch_id=b.id AND m.status='needs_review') mail_review,
 (SELECT count(*) FROM zvpn.mail_delivery_jobs m WHERE m.bulk_batch_id=b.id AND m.status='cancelled') mail_cancelled
 FROM zvpn.bulk_csv_batches b"""


def serialize(row):
    return {key:str(value) if key in ('id','created_at') and value is not None else value for key,value in row.items()}


def list_batches(offset=0):
    with get_connection() as connection:
        rows=connection.execute(SUMMARY+" WHERE b.action IN ('create','delete') ORDER BY b.created_at DESC,b.id DESC LIMIT 100 OFFSET %s",(offset,)).fetchall()
    return [serialize(row) for row in rows]


def batch_detail(batch_id,offset=0):
    with get_connection() as connection:
        batch=connection.execute(SUMMARY+' WHERE b.id=%s',(batch_id,)).fetchone()
        if not batch:raise BatchConflict('Batch not found.')
        rows=connection.execute("""SELECT r.original_fields fields,r.state,r.error,j.status job_status,
            u.deleted_at IS NOT NULL deleted FROM zvpn.bulk_csv_rows r
            LEFT JOIN zvpn.controller_jobs j ON j.id=r.provision_job_id LEFT JOIN zvpn.vpn_users u ON u.id=r.user_id
            WHERE r.batch_id=%s ORDER BY r.row_number LIMIT 25 OFFSET %s""",(batch_id,offset)).fetchall()
    return {'batch':serialize(batch),'rows':rows,'offset':offset,'page_size':25}


def set_mail_paused(batch_id,paused,actor_id):
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute('UPDATE zvpn.bulk_csv_batches SET mail_paused=%s,updated_at=now() WHERE id=%s RETURNING id',(paused,batch_id))
            if not cursor.fetchone():raise BatchConflict('Batch not found.')
            audit_event(cursor,actor_console_user_id=actor_id,action='vpn_user.bulk_csv.mail_pause' if paused else 'vpn_user.bulk_csv.mail_resume',resource_type='bulk_csv_batch',resource_id=batch_id)


def batch_csv(batch_id,results=False):
    with get_connection() as connection:
        batch=connection.execute('SELECT filename,original_csv FROM zvpn.bulk_csv_batches WHERE id=%s',(batch_id,)).fetchone()
        if not batch:raise BatchConflict('Batch not found.')
        if not results:return bytes(batch['original_csv']),batch['filename']
        rows=connection.execute("""SELECT r.row_number,r.username,host(r.ip_address) ip,r.state,r.error,j.status job_status,
            u.deleted_at IS NOT NULL deleted,m.status mail_status FROM zvpn.bulk_csv_rows r
            LEFT JOIN zvpn.controller_jobs j ON j.id=r.provision_job_id LEFT JOIN zvpn.vpn_users u ON u.id=r.user_id
            LEFT JOIN zvpn.mail_delivery_jobs m ON m.bulk_batch_id=r.batch_id AND m.vpn_user_id=r.user_id
            WHERE r.batch_id=%s ORDER BY r.row_number""",(batch_id,)).fetchall()
    stream=io.StringIO(newline='');writer=csv.writer(stream)
    writer.writerow(['CSV Row','Username','VPN IP Address','State','Provisioning','Deleted','Mail','Error'])
    for row in rows:writer.writerow([row[k] for k in ['row_number','username','ip','state','job_status','deleted','mail_status','error']])
    return ('\ufeff'+stream.getvalue()).encode('utf-8'),f'{batch_id}-results.csv'


def batch_zip(batch_id,actor_id):
    key=load_master_key();output=io.BytesIO()
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT a.*,u.username FROM zvpn.bulk_config_archive a
                JOIN zvpn.vpn_users u ON u.id=a.user_id AND u.deleted_at IS NULL AND u.status='active'
                JOIN zvpn.vpn_peers p ON p.id=a.peer_id AND p.deleted_at IS NULL AND p.desired_state='enabled' AND p.credential_version=a.credential_version
                JOIN zvpn.peer_one_time_credentials c ON c.id=a.credential_id AND c.revoked_at IS NULL
                WHERE a.batch_id=%s ORDER BY u.username FOR SHARE OF u,p,c""",(batch_id,))
            configs=cursor.fetchall()
            if not configs:raise BatchConflict('No active archived configurations are available for this batch yet.')
            with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as archive:
                for row in configs:
                    plaintext=AESGCM(key).decrypt(bytes(row['nonce']),bytes(row['encrypted_config']),credential_aad(row['peer_id'],row['credential_version']))
                    if not plaintext.startswith(b'[Interface]'):raise BatchConflict('An archived configuration failed validation.')
                    archive.writestr(row['username']+'.conf',plaintext)
            audit_event(cursor,actor_console_user_id=actor_id,action='vpn_user.bulk_csv.archive_download',resource_type='bulk_csv_batch',resource_id=batch_id,details={'configs':len(configs)})
    return output.getvalue(),f'{batch_id}-conf-{len(configs)}.zip'


def process_bulk_batches():
    from app.services.single_user_create import queue_single_user,Conflict
    from app.services.single_user_contract import ValidationError
    from app.services.bulk_selected import queue_selected_users_operation,BulkSelectedError
    from app.services.bulk_archive import maintain_archives
    with get_connection() as connection:
        with connection.cursor() as cursor:
            maintain_archives(cursor)
            cursor.execute("""UPDATE zvpn.bulk_csv_rows r SET state=CASE WHEN i.status='success' THEN 'deleted' ELSE i.status END,
                error=i.error_message FROM zvpn.bulk_csv_batches b JOIN zvpn.bulk_operation_items i
                ON i.bulk_operation_id=b.delete_operation_id WHERE r.batch_id=b.id AND r.user_id=i.vpn_user_id
                AND (r.state IS DISTINCT FROM CASE WHEN i.status='success' THEN 'deleted' ELSE i.status END
                    OR r.error IS DISTINCT FROM i.error_message)""")
            cursor.execute("""UPDATE zvpn.bulk_csv_batches b SET status=CASE
                WHEN EXISTS(SELECT 1 FROM zvpn.bulk_csv_rows r LEFT JOIN zvpn.controller_jobs j ON j.id=r.provision_job_id
                    WHERE r.batch_id=b.id AND (r.state='failed' OR j.status IN ('failed','cancelled'))) THEN 'partial_failed' ELSE 'completed' END,
                updated_at=now() WHERE b.action='create' AND b.status='queued'
                AND NOT EXISTS(SELECT 1 FROM zvpn.bulk_csv_rows r LEFT JOIN zvpn.controller_jobs j ON j.id=r.provision_job_id
                    WHERE r.batch_id=b.id AND r.state<>'failed' AND (j.id IS NULL OR j.status NOT IN ('success','failed','cancelled')))""")
            cursor.execute("""UPDATE zvpn.bulk_csv_batches b SET status=o.status,updated_at=now()
                FROM zvpn.bulk_operations o WHERE b.delete_operation_id=o.id AND b.status IN ('queued','processing')""")
            cursor.execute("""SELECT r.*,b.actor_id,b.send_mail FROM zvpn.bulk_csv_rows r
                JOIN zvpn.bulk_csv_batches b ON b.id=r.batch_id AND b.action='create' AND b.status='queued'
                WHERE r.state='pending' ORDER BY b.created_at,r.row_number LIMIT 25""")
            pending=cursor.fetchall()
    worked=False
    for row in pending:
        try:
            queue_single_user(actor_console_user_id=row['actor_id'],request_id=row['id'],payload=row['payload'],
                send_email=row['send_mail'] and bool(row['payload'].get('email_id')),bulk_batch_id=row['batch_id'])
            worked=True
        except (Conflict,ValidationError) as exc:
            if 'lifecycle busy' in str(exc):break
            with get_connection() as connection:
                connection.execute("UPDATE zvpn.bulk_csv_rows SET state='failed',error=%s WHERE id=%s",(str(exc)[:500],row['id']))
            worked=True
        except Exception:
            # Database or provisioning infrastructure failures must never silently skip users.
            raise
    with get_connection() as connection:
        batch=connection.execute("SELECT * FROM zvpn.bulk_csv_batches WHERE action='delete' AND status='queued' AND delete_operation_id IS NULL ORDER BY created_at LIMIT 1").fetchone()
        if batch:
            targets=connection.execute('SELECT user_id FROM zvpn.bulk_csv_rows WHERE batch_id=%s ORDER BY row_number',(batch['id'],)).fetchall()
    if batch:
        try:
            operation=queue_selected_users_operation(action='delete',vpn_user_ids=[r['user_id'] for r in targets],actor_console_user_id=batch['actor_id'])
            with get_connection() as connection:
                connection.execute("UPDATE zvpn.bulk_csv_batches SET delete_operation_id=%s,status=%s,updated_at=now() WHERE id=%s",(operation['id'],operation['status'],batch['id']))
            worked=True
        except BulkSelectedError as exc:
            if 'lifecycle busy' not in str(exc):
                with get_connection() as connection:connection.execute("UPDATE zvpn.bulk_csv_batches SET status='failed',detail=%s,updated_at=now() WHERE id=%s",(str(exc)[:500],batch['id']))
    return worked
