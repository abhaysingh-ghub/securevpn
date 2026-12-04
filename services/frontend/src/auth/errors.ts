import { ApiError } from '../api/http'

export function getAuthErrorMessage(
  error: unknown,
): string {
  if (error instanceof ApiError) {
    if (error.status === 401) {
      return error.detail
    }

    if (error.status === 403) {
      return error.detail
    }

    return error.detail
  }

  return 'Unable to complete the request. Please try again.'
}
