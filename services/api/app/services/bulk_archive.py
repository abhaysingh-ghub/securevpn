"""Retain encrypted configurations only for explicitly created bulk users."""

def archive_for_user(cursor,user_id):
    cursor.execute("""INSERT INTO zvpn.bulk_config_archive
        (row_id,batch_id,user_id,peer_id,credential_id,credential_version,encrypted_config,nonce)
        SELECT r.id,r.batch_id,u.id,p.id,c.id,c.credential_version,c.encrypted_config,c.nonce
        FROM zvpn.bulk_csv_rows r JOIN zvpn.bulk_csv_batches b ON b.id=r.batch_id AND b.action='create'
        JOIN zvpn.vpn_users u ON u.id=r.user_id AND u.deleted_at IS NULL AND u.status='active'
        JOIN zvpn.vpn_peers p ON p.vpn_user_id=u.id AND p.deleted_at IS NULL AND p.desired_state='enabled'
        JOIN zvpn.peer_one_time_credentials c ON c.peer_id=p.id AND c.credential_version=p.credential_version
        WHERE u.id=%s AND c.delivered_at IS NULL AND c.revoked_at IS NULL
        AND p.config_delivery_status='available_once' AND c.encryption_algorithm='AES-256-GCM'
        ON CONFLICT(row_id) DO UPDATE SET peer_id=EXCLUDED.peer_id,credential_id=EXCLUDED.credential_id,
        credential_version=EXCLUDED.credential_version,encrypted_config=EXCLUDED.encrypted_config,
        nonce=EXCLUDED.nonce,archived_at=now()""",(user_id,))


def maintain_archives(cursor):
    cursor.execute("""DELETE FROM zvpn.bulk_config_archive a USING zvpn.peer_one_time_credentials c
        WHERE a.credential_id=c.id AND c.revoked_at IS NOT NULL""")
    cursor.execute("""DELETE FROM zvpn.bulk_config_archive a USING zvpn.vpn_users u
        WHERE a.user_id=u.id AND (u.deleted_at IS NOT NULL OR u.status='deleted')""")
    cursor.execute("""DELETE FROM zvpn.bulk_config_archive a USING zvpn.vpn_peers p
        WHERE a.peer_id=p.id AND (p.deleted_at IS NOT NULL OR p.desired_state='deleted'
        OR p.credential_version<>a.credential_version)""")
    cursor.execute("""SELECT DISTINCT r.user_id FROM zvpn.bulk_csv_rows r
        JOIN zvpn.bulk_csv_batches b ON b.id=r.batch_id AND b.action='create'
        JOIN zvpn.controller_jobs j ON j.id=r.provision_job_id AND j.status='success'
        JOIN zvpn.vpn_peers p ON p.vpn_user_id=r.user_id AND p.deleted_at IS NULL
        JOIN zvpn.peer_one_time_credentials c ON c.peer_id=p.id AND c.credential_version=p.credential_version
        LEFT JOIN zvpn.bulk_config_archive a ON a.row_id=r.id
        WHERE c.delivered_at IS NULL AND c.revoked_at IS NULL AND p.config_delivery_status='available_once'
        AND (a.row_id IS NULL OR a.nonce<>c.nonce) LIMIT 100""")
    for row in cursor.fetchall():archive_for_user(cursor,row['user_id'])
