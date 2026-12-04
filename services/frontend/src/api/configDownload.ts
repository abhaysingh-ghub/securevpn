import { apiDownload } from './http'
import type { VpnUserListItem } from './vpnUsers'

export function configurationDownloadBlocker(
  permissions: readonly string[],
  selected: readonly VpnUserListItem[],
  selectionCount: number,
  busy: boolean,
): string | null {
  if (busy) return 'A user operation is in progress.'
  if (!permissions.includes('peer.download_config')) return 'Your account cannot download configurations.'
  if (selectionCount !== 1 || selected.length !== 1) return 'Select exactly one user to download a configuration.'
  const user = selected[0]
  if (user.status !== 'active' || user.peer.desired_state !== 'enabled') return 'The selected user must be active with an enabled peer.'
  if (user.config.revoked_at || user.peer.config_delivery_status === 'revoked') return 'This configuration was revoked. Regenerate Configuration is required to issue a new one.'
  if (user.config.delivered_at || user.peer.config_delivery_status === 'delivered') return 'This configuration has already been downloaded. Use Regenerate Configuration to issue a new one; the previous configuration will become invalid.'
  if (!user.config.expires_at || !Number.isFinite(Date.parse(user.config.expires_at)) || Date.parse(user.config.expires_at) <= Date.now()) return 'This configuration has expired or its expiry is unavailable. Refresh status or use Regenerate Configuration to issue a new one.'
  if (!user.config.download_available || user.peer.config_delivery_status !== 'available_once') return 'The configuration is not ready for download. Wait for provisioning to complete and refresh status.'
  return null
}

export function downloadUserConfiguration(username: string) {
  return apiDownload(`/api/v1/vpn-users/${encodeURIComponent(username)}/config/download`)
}
