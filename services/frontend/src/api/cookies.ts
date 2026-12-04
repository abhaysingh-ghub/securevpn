export const CSRF_COOKIE_NAME = 'zvpn_csrf'

export function getCookie(name: string): string | null {
  if (typeof document === 'undefined') {
    return null
  }

  const prefix = `${name}=`

  const match = document.cookie
    .split('; ')
    .find((entry) => entry.startsWith(prefix))

  if (!match) {
    return null
  }

  const value = match.slice(prefix.length)

  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

export function getCsrfToken(): string | null {
  return getCookie(CSRF_COOKIE_NAME)
}
