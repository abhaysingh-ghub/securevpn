import { apiRequest } from './http'

export type SystemHealthResponse = {
  status: string
  service: string
  database: {
    connected: boolean
    user?: string
    schema?: string
    database?: string
  }
}

export function getSystemHealth():
Promise<SystemHealthResponse> {
  return apiRequest<SystemHealthResponse>(
    '/api/v1/health/ready',
  )
}
