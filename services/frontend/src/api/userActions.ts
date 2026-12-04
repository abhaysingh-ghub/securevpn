import { apiRequest } from './http'
import type { VpnUserListItem } from './vpnUsers'

export type UserDetails = {username:string;actual_name:string|null;email_id:string|null;remarks_tags:string|null}
export function getUserDetails(username:string) {
  return apiRequest<UserDetails>(`/api/v1/vpn-users/${encodeURIComponent(username)}/details`)
}
export function saveUserDetails(username:string,details:{actual_name:string;email_id:string;remarks_tags:string},original:UserDetails) {
  return apiRequest<UserDetails & {changed:boolean}>(`/api/v1/vpn-users/${encodeURIComponent(username)}/details`,{
    method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({...details,
      expected_actual_name:original.actual_name,expected_email_id:original.email_id,expected_remarks_tags:original.remarks_tags})})
}

export type LifecycleAction = 'enable' | 'disable' | 'delete'
export type UserOperation = { id: string; status: string; progress_percent: number; failed_items: number; items?: {username_snapshot: string; status: string; controller_job_id: string}[] }
export function lifecycleBlocker(action: LifecycleAction, permissions: readonly string[], selected: readonly VpnUserListItem[], count: number, busy: boolean, limit: number) {
  if (busy) return 'A user operation is in progress.'
  if (!permissions.includes(`vpn_user.bulk_${action}`)) return `Your account cannot ${action} users.`
  if (!count || selected.length !== count) return 'Select users from the current page.'
  if (!limit) return 'Loading the supported selection limit.'
  if (count > limit) return `Select at most ${limit} users.`
  if (selected.some(u => !u.peer.id || u.ip.status !== 'active' || !['active','disabled'].includes(u.status))) return 'Every selected user must have an allocated, non-deleted peer.'
  if (action === 'enable' && selected.some(u => u.status !== 'disabled' || u.peer.desired_state !== 'disabled' || u.peer.config_delivery_status === 'revoked')) return 'Enable requires disabled users with non-revoked peers.'
  if (action === 'disable' && selected.some(u => u.status !== 'active' || u.peer.desired_state !== 'enabled')) return 'Disable requires active users with enabled peers.'
  return null
}
export function queueUserOperation(action: LifecycleAction, userIds: readonly string[]) {
  return apiRequest<UserOperation>(`/api/v1/vpn-users/bulk/selected/${action}`, {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({vpn_user_ids:userIds})})
}
export function getUserOperation(id: string) {
  return apiRequest<UserOperation>(`/api/v1/vpn-users/bulk/operations/${encodeURIComponent(id)}`)
}
export type PolicyRule = { priority:number; destination_type:'ip'|'cidr'; destination_value:string; protocol:'any'|'tcp'|'udp'|'icmp'; port_start:number|null; port_end:number|null; action:'allow'|'drop'; enabled:boolean }
export type VpnConnection = 'airtel' | 'failover'
export type UserAccessSettings = {expires_at?:string|null;access_expiry_quarterly?:boolean;after_hours_alerts?:boolean;vpn_connection?:VpnConnection}
export type UserPolicy = {policy_name:string;tunnel_mode:'split'|'full'|'restricted_full';default_action:'drop'|'allow';client_allowed_ips:string[];rules:PolicyRule[]} & UserAccessSettings
export type ExpiryReminder = {status:'scheduled'|'queued'|'sending'|'accepted'|'failed'|'skipped'|'cancelled'|'needs_review';due_at:string;expires_at:string;recipient:string|null;accepted_at:string|null;detail:string|null}
export type PolicyState = {peer_id:string;policy:UserPolicy;revision_number:number;apply_status:string;credential_version:number;regeneration_required:boolean;expires_at:string|null;access_expired_at:string|null;access_expiry_quarterly:boolean;expiry_reminder:ExpiryReminder|null;vpn_connection:VpnConnection;vpn_connection_endpoint:string;vpn_connection_pending:boolean;airtel_endpoint:string;failover_endpoint:string|null}
export function getUserPolicy(username: string) { return apiRequest<PolicyState & {after_hours_alerts:boolean}>(`/api/v1/vpn-users/${encodeURIComponent(username)}/policy`) }
export function saveUserPolicy(username: string, policy: UserPolicy, key: string) {
  return apiRequest<{job_id:string;status:string}>(`/api/v1/vpn-users/${encodeURIComponent(username)}/policy`, {method:'PUT',headers:{'Content-Type':'application/json','Idempotency-Key':key},body:JSON.stringify(policy)})
}
export function saveUserExpiry(username:string,expires_at:string|null,access_expiry_quarterly?:boolean) {
  return saveUserAccessSettings(username, {expires_at, access_expiry_quarterly})
}
export function saveUserAccessSettings(username: string, settings: UserAccessSettings) {
  return apiRequest<{expires_at:string|null}>(`/api/v1/vpn-users/${encodeURIComponent(username)}/access-expiry`,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(settings)})
}
export function credentialState(user: VpnUserListItem) {
  if (user.config.revoked_at || user.peer.config_delivery_status === 'revoked') return 'revoked'
  if (user.config.delivered_at || user.peer.config_delivery_status === 'delivered') return 'delivered'
  if (user.config.expires_at && Date.parse(user.config.expires_at) <= Date.now()) return 'expired'
  return user.peer.config_delivery_status ?? 'unavailable'
}
