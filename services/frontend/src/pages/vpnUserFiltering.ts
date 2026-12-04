import { getVpnUsers, type VpnUserListItem, type VpnUsersListResponse } from '../api/vpnUsers'
import { trafficAdvanced, type ConnectionStatus } from './connectionStatus'

export type StatusFilter = '' | 'active' | 'disconnected' | 'disabled'

export function matchesStatusFilter(user: VpnUserListItem, filter: StatusFilter, connection: ConnectionStatus): boolean {
  if (filter === 'active') return connection === 'Active'
  if (filter === 'disconnected') return connection === 'Disconnected'
  if (filter === 'disabled') return user.status === 'disabled'
  return true
}

// Keep filtering global and use the same observations for rows and counts.
// Fetch bounded server pages, preserving the server's numeric VPN IP order.
export async function getVpnUsersForFiltering(search: string): Promise<VpnUsersListResponse> {
  const first = await getVpnUsers({ search, limit: 100, offset: 0 })
  const items = [...first.items]
  const ids = new Set(items.map(user => user.id))
  let page = first
  let offset = first.pagination.returned
  while (page.pagination.has_more) {
    if (!page.pagination.returned) throw new Error('User list changed while refreshing. Refresh again.')
    page = await getVpnUsers({ search, limit: 100, offset })
    if (page.pagination.total !== first.pagination.total) throw new Error('User list changed while refreshing. Refresh again.')
    for (const user of page.items) {
      if (ids.has(user.id)) throw new Error('User list changed while refreshing. Refresh again.')
      ids.add(user.id)
      items.push(user)
    }
    offset += page.pagination.returned
  }
  if (items.length !== page.pagination.total) throw new Error('Incomplete user list. Refresh again.')
  return { ...page, items, pagination: { total: items.length, limit: items.length, offset: 0, returned: items.length, has_more: false } }
}

export function updateTrafficEvidence(previous: readonly VpnUserListItem[], current: readonly VpnUserListItem[], evidence: Readonly<Record<string, number>>): Record<string, number> {
  const previousById = new Map(previous.map(user => [user.id, user.runtime]))
  const next: Record<string, number> = {}
  for (const user of current) {
    const before = previousById.get(user.id)
    if (trafficAdvanced(before ?? null, user.runtime)) next[user.id] = Date.parse(user.runtime.collected_at!)
    else if (user.runtime.telemetry_available && (before?.rx_bytes_total ?? 0) <= (user.runtime.rx_bytes_total ?? 0) && evidence[user.id] !== undefined) next[user.id] = evidence[user.id]
  }
  return next
}
