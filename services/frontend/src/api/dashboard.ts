import { apiRequest } from './http'

export type DashboardSummaryResponse = {
  server_time_utc: string

  kpis: {
    total_vpn_users: number
    disabled_users: number
    configs_awaiting_download: number
    connected_now: number | null
  }

  connected_now_availability: {
    available: boolean
    reason: string
    current_peers: number
    peers_with_runtime: number
    peers_without_runtime: number
    newest_runtime_collection:
      string | null
    newest_handshake:
      string | null
  }
}

export type DashboardActivityItem = {
  id: string
  category:
    | 'authentication'
    | 'security'
    | 'vpn'
    | 'administration'
    | string

  action: string
  title: string
  actor: string
  result: string
  source_ip: string | null
  created_at: string
}

export type DashboardRecentActivityResponse = {
  server_time_utc: string
  items: DashboardActivityItem[]
}

export const dashboardQueryKeys = {
  all: [
    'dashboard',
  ] as const,

  summary: [
    'dashboard',
    'summary',
  ] as const,

  recentActivity: (
    limit: number,
  ) => [
    'dashboard',
    'recent-activity',
    limit,
  ] as const,
}

export function getDashboardSummary():
Promise<DashboardSummaryResponse> {
  return apiRequest<DashboardSummaryResponse>(
    '/api/v1/dashboard/summary',
  )
}

export function getDashboardRecentActivity(
  limit = 8,
):
Promise<DashboardRecentActivityResponse> {
  return apiRequest<DashboardRecentActivityResponse>(
    `/api/v1/dashboard/recent-activity?limit=${limit}`,
  )
}
