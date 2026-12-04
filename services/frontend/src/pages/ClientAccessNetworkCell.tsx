import { useQuery } from '@tanstack/react-query'
import { getUserPolicy } from '../api/userActions'
import { allowedDestinations } from './RestrictedFullTunnelRoutes'

export function ClientAccessNetworkCell({username, peerId, canViewPolicy}: {username: string; peerId: string | null; canViewPolicy: boolean}) {
  const policy = useQuery({
    queryKey: ['policy', username],
    queryFn: () => getUserPolicy(username),
    enabled: canViewPolicy && peerId !== null,
    retry: false,
    refetchOnWindowFocus: true,
  })
  if (!canViewPolicy) return <span title="Viewing client access networks requires policy.view.">Unavailable</span>
  if (!peerId) return <span>—</span>
  if (policy.isPending) return <span className="text-mute">Loading…</span>
  if (policy.isError || !policy.data || policy.data.peer_id !== peerId || !Array.isArray(policy.data.policy.client_allowed_ips)) {
    return <span title="Client access networks could not be loaded. Use Refresh to retry." className="text-mute">Unavailable</span>
  }
  const access = policy.data.policy
  const restricted = access.tunnel_mode === 'restricted_full'
  const networks = restricted ? allowedDestinations(access.rules) : access.client_allowed_ips
  return <div className="min-w-48 max-w-72 break-words">
    {restricted && <span className="block text-xs text-dim">Allowed IPs</span>}
    <span className="block font-mono text-[13px] leading-5">{networks.length ? networks.join(', ') : '—'}</span>
  </div>
}
