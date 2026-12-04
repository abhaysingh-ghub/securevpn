"""Fenced policy job using the existing validated executor RPC, without key rotation."""
import hashlib
import json
import sys
import single_user_contract as contract

def prepare(api,job):
    with api.db_connect() as connection, connection.transaction(), connection.cursor() as cursor:
        api.job_recovery.guard(api,cursor,job)
        cursor.execute("""SELECT p.id AS peer_id,p.vpn_user_id,p.public_key,p.credential_version,
            host(a.ip_address) AS vpn_ip,a.id AS ip_allocation_id
            FROM zvpn.vpn_peers p JOIN zvpn.vpn_users u ON u.id=p.vpn_user_id
            JOIN zvpn.vpn_ip_allocations a ON a.peer_id=p.id AND a.status='active'
            WHERE p.id=%s AND p.deleted_at IS NULL AND u.deleted_at IS NULL
            AND u.status='active' AND p.desired_state='enabled' FOR UPDATE OF p,u,a""", (job['resource_id'],))
        rows=cursor.fetchall()
        if len(rows)!=1: raise RuntimeError('Policy peer is not eligible')
        peer=dict(rows[0])
        if peer['credential_version']!=job['payload']['expected_credential_version']:
            raise RuntimeError('Credential version changed before policy update')
        cursor.execute("""SELECT revision_number FROM zvpn.config_revisions WHERE resource_type='vpn_peer'
            AND resource_id=%s ORDER BY revision_number DESC LIMIT 1""", (peer['peer_id'],))
        revision=cursor.fetchone()
        if not revision or revision['revision_number']!=job['payload']['expected_revision']:
            raise RuntimeError('Configuration revision changed before policy update')
        return peer

def apply(api,job,prepared,cursor=None):
    if cursor is None:
        with api.db_connect() as connection, connection.transaction(), connection.cursor() as owned:
            return apply(api,job,prepared,owned)
    api.job_recovery.guard(api,cursor,job,prepared)
    policy=contract.policy(job['payload']['policy'],api.MAX_NETWORK_POLICY_RULES)
    desired=dict(vpn_ip=prepared['vpn_ip'],default_action=policy['default_action'],rules=policy['rules'])
    result=api.executor_request(api.build_executor_firewall_policy_request(desired,'policy-job-'+str(job['id'])))
    if (not isinstance(result,dict) or result.get('status')!='applied'
        or result.get('vpn_ip')!=prepared['vpn_ip'] or result.get('default_action')!=policy['default_action']
        or any(result.get(k)!='match' for k in ('forward_map_state','input_map_state','return_map_state'))):
        raise RuntimeError('Policy runtime verification failed')
    api.job_recovery.guard(api,cursor,job,prepared)
    return policy

def finish(api,job,prepared):
    with api.db_connect() as connection, connection.transaction(), connection.cursor() as cursor:
        # Re-apply after recovery too; key/IP presence alone never proves firewall policy.
        policy=apply(api,job,prepared,cursor)
        cursor.execute("SELECT id FROM zvpn.access_policies WHERE peer_id=%s AND enabled=true FOR UPDATE", (prepared['peer_id'],))
        rows=cursor.fetchall()
        if len(rows)!=1: raise RuntimeError('Policy is missing or ambiguous')
        policy_id=rows[0]['id']
        cursor.execute("""UPDATE zvpn.access_policies SET policy_name=%s,tunnel_mode=%s,
            default_action=%s,updated_at=now() WHERE id=%s""",
            (policy['policy_name'],policy['tunnel_mode'],policy['default_action'],policy_id))
        cursor.execute("DELETE FROM zvpn.policy_rules WHERE policy_id=%s", (policy_id,))
        for rule in policy['rules']:
            cursor.execute("""INSERT INTO zvpn.policy_rules(policy_id,priority,destination_type,destination_value,
                protocol,port_start,port_end,action,enabled) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,true)""",
                (policy_id,rule['priority'],rule['destination_type'],rule['destination_value'],rule['protocol'],rule['port_start'],rule['port_end'],rule['action']))
        cursor.execute("""SELECT revision_number,desired_config FROM zvpn.config_revisions WHERE resource_type='vpn_peer'
            AND resource_id=%s ORDER BY revision_number DESC LIMIT 1""", (prepared['peer_id'],))
        revision=cursor.fetchone()
        if revision['revision_number']!=job['payload']['expected_revision']:
            raise RuntimeError('Revision changed during policy application')
        config=dict(revision['desired_config'])
        routes_changed=config.get('client_allowed_ips')!=policy['client_allowed_ips']
        config.update(client_allowed_ips=policy['client_allowed_ips'],client_routes_source='single_user_policy',
            configuration_regeneration_required=routes_changed or bool(config.get('configuration_regeneration_required',False)),
            policy_job_id=str(job['id']))
        digest=hashlib.sha256(json.dumps(config,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        cursor.execute("""INSERT INTO zvpn.config_revisions(resource_type,resource_id,revision_number,
            desired_config,config_hash,apply_status,created_by,applied_at)
            VALUES ('vpn_peer',%s,%s,%s,%s,'applied',%s,now())""",
            (prepared['peer_id'],revision['revision_number']+1,api.Jsonb(config),digest,job['payload']['actor_console_user_id']))
        cursor.execute("UPDATE zvpn.controller_jobs SET status='success',finished_at=now(),error_message=NULL WHERE id=%s", (job['id'],))
        api.job_recovery.completed(api,cursor,job)
        api.log('Access policy verified: peer='+str(prepared['peer_id'])+' job='+str(job['id']))
