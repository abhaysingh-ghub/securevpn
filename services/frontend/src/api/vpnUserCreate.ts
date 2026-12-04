import { apiRequest } from './http'
import { rulesForClientNetworks } from './networkPolicyRules'

export type CreateUserFields = {
  username: string; ip_address: string; actual_username: string; email_id: string;
  remark: string; policy_name: string; tunnel_mode: 'split' | 'full' | 'restricted_full'; client_routes: string;
  vpn_connection?: 'airtel' | 'failover';
}

function isIpv4(value: string): boolean {
  const parts = value.split('.')
  return parts.length === 4 && parts.every(p => /^(0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255)
}

export function buildCreateUserPayload(fields: CreateUserFields) {
  const username = fields.username.trim()
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(username)) throw new Error('Username must contain 1–64 letters, digits, dots, underscores or hyphens, starting with a letter or digit.')
  const ip = fields.ip_address.trim()
  if (!isIpv4(ip)) throw new Error('Enter a valid IPv4 VPN address without a prefix.')
  const mode = fields.tunnel_mode
  if (!['split', 'full', 'restricted_full'].includes(mode)) throw new Error('Select a supported tunnel policy.')
  const destinations = mode === 'full' ? ['0.0.0.0/0'] : [...new Set(fields.client_routes.split(/[\s,]+/).filter(Boolean))]
  if (destinations.length < 1 || destinations.length > 64) throw new Error('Enter 1–64 IPv4 client access networks or allowed destinations.')
  for (const route of destinations) {
    const parts = route.split('/')
    if (parts.length > 2 || !isIpv4(parts[0]) || (parts.length === 2 && (!/^[0-9]{1,2}$/.test(parts[1]) || Number(parts[1]) > 32))) throw new Error('Client access networks and allowed destinations must be IPv4 addresses or CIDRs, such as 10.0.44.178/32. URLs are not supported.')
    if (mode === 'split' && parts[1] !== undefined && Number(parts[1]) === 0) throw new Error('Use a full-tunnel policy for the default route.')
    if (mode === 'restricted_full' && parts[1] !== undefined && Number(parts[1]) === 0) throw new Error('Restricted Full Tunnel requires specific allowed destinations, not 0.0.0.0/0. Use Full Tunnel for unrestricted access.')
  }
  const routes = mode === 'split' ? destinations : ['0.0.0.0/0']
  const rules = rulesForClientNetworks(mode === 'restricted_full' ? 'split' : mode, destinations, [])
  const optional = {
    ...(fields.actual_username.trim() ? { actual_username: fields.actual_username.trim() } : {}),
    ...(fields.email_id.trim() ? { email_id: fields.email_id.trim() } : {}),
    ...(fields.remark.trim() ? { remark: fields.remark.trim() } : {}),
  }
  if (fields.actual_username.trim().length > 128 || fields.remark.trim().length > 4096) throw new Error('The name or remark is too long.')
  if (fields.email_id.trim() && (fields.email_id.trim().length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(fields.email_id.trim()))) throw new Error('Enter a valid email address or leave it blank.')
  const name = fields.policy_name.trim() || 'Default deny'
  if (name.length > 128) throw new Error('Policy name must be at most 128 characters.')
  return {
    username, ip_address: ip, ...optional,
    ...(fields.vpn_connection === 'failover' ? { vpn_connection: fields.vpn_connection } : {}),
    policy: { policy_name: name, tunnel_mode: mode, default_action: mode === 'full' ? 'allow' : 'drop', client_allowed_ips: routes, rules },
  }
}

export type CreateUserPayload = ReturnType<typeof buildCreateUserPayload> & { send_email?: boolean; expires_at?: string | null; access_expiry_quarterly?: boolean; after_hours_alerts?: boolean }
export type CreatedUser = { job_id: string; vpn_user_id: string; username: string; vpn_ip: string; status: string; mail_job_id?: string | null }
export type CreationJob = { id: string; resource_id: string; status: string; attempts: number }

export type NextAvailableVpnIp = { next_available_ip: string | null; status: 'available' | 'exhausted' | 'no_pool'; failover_endpoint?: string | null; direct_endpoint: string; default_allowed_ips: string[] }

export function getNextAvailableVpnIp() {
  return apiRequest<NextAvailableVpnIp>('/api/v1/vpn-users/next-available-ip')
}

export function creationRequestIdentity(previous: { signature: string; key: string } | null, payload: CreateUserPayload, newKey: () => string) {
  const signature = JSON.stringify(payload)
  return previous?.signature === signature ? previous : { signature, key: newKey() }
}

export function createVpnUser(payload: CreateUserPayload, idempotencyKey: string) {
  return apiRequest<CreatedUser>('/api/v1/vpn-users/create', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'Idempotency-Key': idempotencyKey }, body: JSON.stringify(payload),
  })
}

export function getCreationJob(jobId: string) {
  return apiRequest<CreationJob>(`/api/v1/vpn-users/bulk/jobs/${encodeURIComponent(jobId)}`)
}
