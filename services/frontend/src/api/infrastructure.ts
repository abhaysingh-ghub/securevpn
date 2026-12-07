import { apiRequest } from './http'

export type InfrastructureHost = {
  hostname: string
  os_name: string
  addresses: string[]
  cpu_cores: number | null
  cpu_percent: number | null
  memory_total_bytes: number
  memory_used_bytes: number
  disk_total_bytes: number
  disk_used_bytes: number
  uptime_seconds: number
}

export type InfrastructureService = {
  name: string
  state: string
  health: string | null
  restarts: number | null
}

export type InfrastructureSnapshot = {
  collected_at: string | null
  server_time_utc: string
  interval_seconds: number
  stale: boolean
  vpn_endpoint: string | null
  host: InfrastructureHost | null
  services: InfrastructureService[] | null
}

export const infrastructureKey = ['dashboard', 'infrastructure'] as const
export const getInfrastructure = () => apiRequest<InfrastructureSnapshot>('/api/v1/dashboard/infrastructure')
