import type { VpnUserListItem } from '../api/vpnUsers'

export type ConnectionStatus = 'Active' | 'Disconnected' | 'Unknown'

// Observation freshness comes from the API's existing runtime contract.
// Connection liveness is inferred over that same window, not account state.
export function connectionStatus(runtime: VpnUserListItem['runtime'], now: number, failed = false, trafficAt: number | null = null): ConnectionStatus {
  const windowMs = runtime.stale_after_seconds * 1000
  const collected = Date.parse(runtime.collected_at ?? '')
  if (failed || !runtime.available || !Number.isFinite(now) || !Number.isFinite(windowMs) || windowMs <= 0
    || !Number.isFinite(collected) || collected > now || now - collected > windowMs) return 'Unknown'
  if (runtime.actual_state === 'missing' || runtime.actual_state === 'disabled') return 'Disconnected'
  if (runtime.actual_state !== 'present' || !runtime.telemetry_available) return 'Unknown'
  const handshake = runtime.latest_handshake_at === null ? null : Date.parse(runtime.latest_handshake_at)
  if (handshake !== null && (!Number.isFinite(handshake) || handshake > collected)) return 'Unknown'
  if (handshake !== null && now - handshake <= windowMs) return 'Active'
  if (trafficAt !== null && trafficAt <= collected && now - trafficAt <= windowMs) return 'Active'
  return 'Disconnected'
}

export function trafficAdvanced(previous: VpnUserListItem['runtime'] | null, current: VpnUserListItem['runtime']): boolean {
  if (!previous || !previous.telemetry_available || !current.telemetry_available
    || Date.parse(current.collected_at ?? '') <= Date.parse(previous.collected_at ?? '')) return false
  // Received bytes prove peer activity; outbound queued traffic alone does not.
  return typeof previous.rx_bytes_total === 'number' && typeof current.rx_bytes_total === 'number'
    && current.rx_bytes_total > previous.rx_bytes_total
}

// Return only a recorded timestamp, or an honest absence/unavailability label.
export function lastHandshakeValue(runtime: VpnUserListItem['runtime'], now: number, failed = false): string {
  if (connectionStatus(runtime, now, failed) === 'Unknown') return 'Unknown'
  if (runtime.latest_handshake_at !== null) {
    const handshake = Date.parse(runtime.latest_handshake_at)
    return Number.isFinite(handshake) && handshake <= Date.parse(runtime.collected_at ?? '') ? runtime.latest_handshake_at : 'Unknown'
  }
  // A fresh installed peer with zero received bytes and no handshake supports
  // never-connected; absent peers and historical counters do not.
  return runtime.telemetry_available && runtime.actual_state === 'present' && runtime.rx_bytes_total === 0 ? 'No Handshake' : 'Unknown'
}
