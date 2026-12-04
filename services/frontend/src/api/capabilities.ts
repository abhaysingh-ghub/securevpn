import { apiRequest } from './http'

export type UiCapabilitiesResponse = {
  product: string
  api_version: string
  environment: string

  limits: {
    max_bulk_users: number
  }

  ui: {
    timezone: string
    timezone_label: string
    clock_tick_seconds: number

    refresh: {
      dashboard_seconds: number
      active_operation_seconds: number
      peer_runtime_seconds: number
      supported_intervals_seconds: number[]
      manual_refresh_enabled: boolean
      auto_refresh_can_be_disabled: boolean
    }

    live_status: {
      enabled: boolean
      states: string[]
    }
  }

  features: Record<string, boolean>

  server_time_utc: string
}

export function getUiCapabilities():
Promise<UiCapabilitiesResponse> {
  return apiRequest<UiCapabilitiesResponse>(
    '/api/v1/meta/capabilities',
  )
}
