import { apiRequest } from './http'
import type { VpnUserListItem } from './vpnUsers'

export type RegenerationRequest = {
  job_id: string
  peer_id: string
  current_credential_version: number
  target_credential_version: number
  status: string
}

export type RegenerationJob = { id: string; status: string; attempts: number }

export function configurationRegenerationBlocker(
  permissions: readonly string[], selected: readonly VpnUserListItem[],
  selectionCount: number, busy: boolean,
): string | null {
  if (busy) return 'A configuration operation is in progress.'
  if (!permissions.includes('peer.regenerate_credentials')) return 'Your account cannot regenerate configurations.'
  if (selectionCount !== 1 || selected.length !== 1) return 'Select exactly one user to regenerate a configuration.'
  const user = selected[0]
  if (user.status !== 'active' || user.peer.desired_state !== 'enabled' || !user.peer.id || user.ip.status !== 'active') return 'Regeneration requires an active user, enabled peer and active VPN IP allocation.'
  return null
}

export function regenerateUserConfiguration(username: string) {
  return apiRequest<RegenerationRequest>(`/api/v1/vpn-users/${encodeURIComponent(username)}/config/regenerate`, { method: 'POST' })
}

export function regenerateAndMailConfiguration(username: string, recipient: string, credentialVersion: number, key: string) {
  return apiRequest<{job_id: string; mail_job_id: string}>(`/api/v1/vpn-users/${encodeURIComponent(username)}/config/regenerate-and-mail`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json', 'Idempotency-Key': key},
    body: JSON.stringify({recipient, credential_version: credentialVersion}),
  })
}

export function getRegenerationJob(jobId: string) {
  return apiRequest<RegenerationJob>(`/api/v1/vpn-users/bulk/jobs/${encodeURIComponent(jobId)}`)
}
