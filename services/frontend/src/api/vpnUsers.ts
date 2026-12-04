import { apiRequest } from './http'


export type VpnUserStatus =
  | 'active'
  | 'disabled'

export type LiveMetrics = {
  public_ip: string | null
  endpoint_seen_at: string | null
  location: {
    status: string; provider: string; region: string | null; country: string | null
    country_code: string | null; city: string | null; organization: string | null; asn: number | null
    latitude: number | null; longitude: number | null; timezone: string | null
    accuracy_km: number | null; looked_up_at: string | null
  }
  traffic: {
    available: boolean; sampled_at: string | null; rx_bytes_per_second: number | null
    tx_bytes_per_second: number | null; counter_epoch: number | null; perspective: string
  }
}

export type EndpointHistory = {
  items: { id: number; observed_at: string; previous_ip: string | null; public_ip: string
    event_type: string; region: string | null; country: string | null; organization: string | null; asn: number | null }[]
  has_more: boolean; next_before_id: number | null
}

export function getEndpointHistory(userId: string, beforeId?: number): Promise<EndpointHistory> {
  return apiRequest(`/api/v1/vpn-users/${encodeURIComponent(userId)}/endpoint-history?limit=50${beforeId ? `&before_id=${beforeId}` : ''}`)
}

export type DailyUsage = {
  timezone: string; tracking_started_at: string | null; server_time_utc: string; note: string
  items: { date: string; recorded: boolean; rx_bytes: number | null; tx_bytes: number | null
    total_bytes: number | null; status: 'not_recorded' | 'partial' | 'recorded'
    observed_from: string | null; observed_through: string | null; counter_resets: number; estimated: boolean }[]
}

export function getDailyUsage(userId: string): Promise<DailyUsage> {
  return apiRequest(`/api/v1/vpn-users/${encodeURIComponent(userId)}/daily-usage`)
}


export type VpnUserListItem = {
  id: string
  username: string
  display_name: string | null
  email: string | null
  status: VpnUserStatus | string

  expires_at: string | null
  access_expiry_quarterly?: boolean
  access_expired_at?: string | null
  expiry_operation_status?: string | null
  created_at: string
  updated_at: string

  live_metrics?: LiveMetrics

  peer: {
    id: string | null
    name: string | null
    desired_state: string | null
    config_delivery_status: string | null
    credential_version: number | null
  }

  ip: {
    address: string | null
    allocation_type: string | null
    status: string | null
  }

  runtime: {
    stale_after_seconds: number
    telemetry_available: boolean
    available: boolean
    actual_state: string | null
    sync_status: string | null
    endpoint_ip: string | null
    endpoint_port: number | null
    latest_handshake_at: string | null
    rx_bytes_total: number | null
    tx_bytes_total: number | null
    collected_at: string | null
  }

  config: {
    download_available: boolean
    expires_at: string | null
    delivered_at: string | null
    revoked_at: string | null
  }
}


export type VpnUsersListResponse = {
  server_time_utc: string

  items: VpnUserListItem[]

  pagination: {
    total: number
    limit: number
    offset: number
    returned: number
    has_more: boolean
  }
}


export type VpnUsersListParams = {
  search?: string
  status?: VpnUserStatus | ''
  limit?: number
  offset?: number
}


export const vpnUsersQueryKeys = {
  all: [
    'vpn-users',
  ] as const,

  list: (
    params: VpnUsersListParams,
  ) => [
    'vpn-users',
    'list',
    params.search ?? '',
    params.status ?? '',
    params.limit ?? 50,
    params.offset ?? 0,
  ] as const,
}


export function getVpnUsers(
  params: VpnUsersListParams = {},
): Promise<VpnUsersListResponse> {
  const query =
    new URLSearchParams()

  const search =
    params.search?.trim()

  if (search) {
    query.set(
      'search',
      search,
    )
  }

  if (params.status) {
    query.set(
      'status',
      params.status,
    )
  }

  query.set(
    'limit',
    String(
      params.limit ?? 50,
    ),
  )

  query.set(
    'offset',
    String(
      params.offset ?? 0,
    ),
  )

  return apiRequest<VpnUsersListResponse>(
    `/api/v1/vpn-users?${query.toString()}`,
  )
}
