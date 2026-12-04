\set stock_rbac `cat /package/rbac.json`
\set installation `cat /run/bootstrap/install.json`

INSERT INTO zvpn.permissions (permission_code, category, description)
SELECT item->>'code', item->>'category', item->>'description'
FROM jsonb_array_elements(:'stock_rbac'::jsonb->'permissions') item;

INSERT INTO zvpn.roles (role_name, description, is_system)
SELECT item->>'name', item->>'description', true
FROM jsonb_array_elements(:'stock_rbac'::jsonb->'roles') item;

INSERT INTO zvpn.role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM jsonb_array_elements(:'stock_rbac'::jsonb->'roles') item
JOIN zvpn.roles r ON r.role_name=item->>'name'
CROSS JOIN LATERAL jsonb_array_elements_text(item->'permissions') AS entry(code)
JOIN zvpn.permissions p ON p.permission_code=entry.code;

INSERT INTO zvpn.console_users (username, display_name, password_hash)
VALUES (:'installation'::jsonb->>'admin_user', 'SECUREVPN Administrator', :'installation'::jsonb->>'admin_hash');
INSERT INTO zvpn.console_user_roles (console_user_id, role_id)
SELECT u.id, r.id FROM zvpn.console_users u CROSS JOIN zvpn.roles r
WHERE u.username=:'installation'::jsonb->>'admin_user' AND r.role_name='SuperAdmin';

INSERT INTO zvpn.ip_pools (pool_name, vpn_cidr, server_ip, first_assignable, last_assignable)
SELECT 'primary-wireguard-pool', (c->>'vpn_cidr')::cidr, (c->>'vpn_ip')::inet,
       (c->>'first_client')::inet, (c->>'last_client')::inet FROM (SELECT :'installation'::jsonb c) settings;

INSERT INTO zvpn.system_settings (setting_key, setting_value)
SELECT setting.key, setting.value FROM (SELECT :'installation'::jsonb c) config
CROSS JOIN LATERAL jsonb_each(jsonb_build_object(
    'vpn.interface_name', 'wg0', 'vpn.cidr', c->>'vpn_cidr', 'vpn.server_ip', c->>'vpn_ip',
    'vpn.listen_port', (c->>'vpn_port')::integer, 'vpn.public_endpoint', c->>'endpoint',
    'vpn.server_public_key', c->>'vpn_public_key', 'vpn.client_address_prefix', 32,
    'vpn.persistent_keepalive_seconds', 25, 'vpn.default_allowed_ips', c->'allowed_networks',
    'network.default_corporate_network', c->'allowed_networks'->>0,
    'auth.csrf_enabled', true, 'auth.lockout_duration_minutes', 15, 'auth.max_active_sessions_per_user', 5,
    'auth.max_failed_login_attempts', 5, 'auth.mfa_required', false, 'auth.password_min_length', 12,
    'auth.session_absolute_timeout_hours', 12, 'auth.session_idle_timeout_minutes', 30, 'auth.session_token_bytes', 32,
    'monitoring.peer_active_threshold_seconds', 180, 'policy.client_to_client_default', false,
    'policy.domain_rules_enabled', false, 'policy.selective_peer_to_peer_enabled', true,
    'security.one_time_config_delivery', true, 'security.one_time_config_ttl_minutes', 60,
    'session.default_retention_days', 7, 'session.max_retention_days', 90
)) AS setting;

INSERT INTO zvpn.mail_sender_control (id) VALUES (1);
INSERT INTO zvpn.schema_migrations (version, description) VALUES ('package-0.1.0', 'SECUREVPN base package schema');
