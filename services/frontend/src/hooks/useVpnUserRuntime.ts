import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { vpnUsersQueryKeys, type VpnUserListItem } from '../api/vpnUsers'
import { connectionStatus } from '../pages/connectionStatus'
import { getVpnUsersForFiltering, updateTrafficEvidence } from '../pages/vpnUserFiltering'

// Shared by Dashboard counts and the VPN USERS status column/filter.
export function useVpnUserRuntime(search: string, enabled: boolean) {
  const [clock, setClock] = useState(0)
  useEffect(() => {
    const tick = () => setClock(Date.now())
    tick()
    const timer = window.setInterval(tick, 5000)
    return () => window.clearInterval(timer)
  }, [])
  const query = useQuery({
    queryKey: [...vpnUsersQueryKeys.all, 'runtime-filter-list', search],
    queryFn: () => getVpnUsersForFiltering(search),
    enabled,
    retry: false,
    refetchOnWindowFocus: true,
    refetchInterval: query => query.state.data?.items.some(user => user.expires_at) ? 5000 : false,
  })
  const previousUsers = useRef<readonly VpnUserListItem[]>([])
  const [trafficEvidence, setTrafficEvidence] = useState<Record<string, number>>({})
  useEffect(() => {
    if (!query.data) return
    const current = query.data.items
    const before = previousUsers.current
    setTrafficEvidence(previous => updateTrafficEvidence(before, current, previous))
    previousUsers.current = current
  }, [query.data])
  const observationNow = Date.parse(query.data?.server_time_utc ?? '') + Math.max(0, clock - query.dataUpdatedAt)
  const allUsers = query.data?.items ?? []
  const connections = new Map(allUsers.map(user => [user.id, connectionStatus(user.runtime, observationNow, query.isError, trafficEvidence[user.id] ?? null)]))
  return { query, observationNow, allUsers, connections }
}
