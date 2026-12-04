import type { QueryClient } from '@tanstack/react-query'
import { vpnUsersQueryKeys } from '../api/vpnUsers'

// Join requests already in flight instead of cancelling or duplicating them.
export async function refreshVpnUsersPage(client: QueryClient): Promise<boolean> {
  const results = await Promise.allSettled([
    client.refetchQueries({ queryKey: vpnUsersQueryKeys.all, type: 'active' }, { throwOnError: true, cancelRefetch: false }),
    client.refetchQueries({ queryKey: ['policy'], type: 'active' }, { throwOnError: true, cancelRefetch: false }),
  ])
  return results.every(result => result.status === 'fulfilled')
}
