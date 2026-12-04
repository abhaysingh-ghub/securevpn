import { apiRequest } from '../api/http'
import type {
  AuthenticatedResponse,
  LoginRequest,
  LogoutResponse,
  PasswordChangeRequest,
} from './types'

const JSON_HEADERS = {
  'Content-Type': 'application/json',
}

export function login(
  input: LoginRequest,
): Promise<AuthenticatedResponse> {
  return apiRequest<AuthenticatedResponse>(
    '/api/v1/auth/login',
    {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify(input),
    },
  )
}

export function getCurrentUser():
Promise<AuthenticatedResponse> {
  return apiRequest<AuthenticatedResponse>(
    '/api/v1/auth/me',
  )
}

export function logout():
Promise<LogoutResponse> {
  return apiRequest<LogoutResponse>(
    '/api/v1/auth/logout',
    {
      method: 'POST',
    },
  )
}

export async function changePassword(
  input: PasswordChangeRequest,
): Promise<void> {
  await apiRequest<unknown>(
    '/api/v1/auth/password/change',
    {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify(input),
    },
  )
}
