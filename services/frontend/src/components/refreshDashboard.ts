import { onlineManager, type QueryClient } from '@tanstack/react-query'

// Refresh every visible data query, joining requests that are already running.
// Mark hidden data stale so opening another dashboard page loads fresh data too.
export async function refreshDashboard(client: QueryClient): Promise<boolean> {
  await client.invalidateQueries({ refetchType: 'none' })
  if (!onlineManager.isOnline()) return false
  const queries = client.getQueryCache().findAll({ type: 'active' })
    .filter(query => !query.isDisabled())
  const results = await Promise.allSettled(queries.map(query =>
    client.refetchQueries(
      { queryKey: query.queryKey, exact: true, type: 'active' },
      { cancelRefetch: false, throwOnError: true },
    ),
  ))
  return results.every(result => result.status === 'fulfilled')
    && queries.every(query => query.state.status === 'success' && query.state.fetchStatus !== 'paused')
}
