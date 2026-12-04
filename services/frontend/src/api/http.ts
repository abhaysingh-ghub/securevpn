import { getCsrfToken } from './cookies'

const SAFE_METHODS = new Set([
  'GET',
  'HEAD',
  'OPTIONS',
])

export class ApiError extends Error {
  readonly status: number
  readonly detail: string
  readonly body: unknown

  constructor(
    status: number,
    detail: string,
    body: unknown,
  ) {
    super(detail)

    this.name = 'ApiError'
    this.status = status
    this.detail = detail
    this.body = body
  }
}

function extractErrorDetail(
  body: unknown,
  status: number,
): string {
  if (
    typeof body === 'object'
    && body !== null
    && 'detail' in body
    && typeof body.detail === 'string'
  ) {
    return body.detail
  }

  return `Request failed with HTTP ${status}`
}

async function readResponseBody(
  response: Response,
): Promise<unknown> {
  if (response.status === 204) {
    return null
  }

  const contentType =
    response.headers.get('content-type') ?? ''

  if (contentType.includes('application/json')) {
    return response.json()
  }

  const text = await response.text()

  return text.length > 0 ? text : null
}

async function authenticatedResponse(
  path: string,
  init: RequestInit = {},
): Promise<Response> {
  if (!path.startsWith('/api/')) {
    throw new Error(
      'API requests must use a same-origin /api/ path',
    )
  }

  const method = (
    init.method ?? 'GET'
  ).toUpperCase()

  const headers = new Headers(init.headers)

  if (!SAFE_METHODS.has(method)) {
    const csrfToken = getCsrfToken()

    if (csrfToken) {
      headers.set(
        'X-CSRF-Token',
        csrfToken,
      )
    }
  }

  const response = await fetch(
    path,
    {
      ...init,
      method,
      headers,
      credentials: 'include',
      cache: 'no-store',
    },
  )

  if (!response.ok) {
    const body = await readResponseBody(response)
    throw new ApiError(
      response.status,
      extractErrorDetail(
        body,
        response.status,
      ),
      body,
    )
  }

  return response
}

export async function apiRequest<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  return await readResponseBody(await authenticatedResponse(path, init)) as T
}

export async function apiFile(path:string,method:'GET'|'POST'='GET'):Promise<{blob:Blob;filename:string}>{
  const response=await authenticatedResponse(path,{method})
  const disposition=response.headers.get('content-disposition')??''
  const encoded=/filename\*=UTF-8''([^;]+)/i.exec(disposition)?.[1]
  let filename='download.zip'
  try{filename=encoded?decodeURIComponent(encoded):/filename="([^"]+)"/i.exec(disposition)?.[1]??filename}catch{/* retain safe fallback */}
  filename=filename.replace(/[\\/<>:"|?*\u0000-\u001f]/g,'_')
  return {blob:await response.blob(),filename}
}

export async function apiDownload(path: string): Promise<{ blob: Blob; filename: string }> {
  const response = await authenticatedResponse(path, { method: 'POST' })
  if (!response.headers.get('content-type')?.toLowerCase().startsWith('text/plain')) {
    throw new Error('The configuration response was not a text file. Refresh delivery status before retrying.')
  }
  const disposition = response.headers.get('content-disposition') ?? ''
  const filename = /filename="([^"]+)"/i.exec(disposition)?.[1] ?? 'vpn-client.conf'
  const safeFilename = Array.from(filename, (character) =>
    character.charCodeAt(0) < 32 || /[\\/<>:"|?*]/.test(character) ? '_' : character,
  ).join('')
  return {
    blob: await response.blob(),
    filename: safeFilename.endsWith('.conf') ? safeFilename : 'vpn-client.conf',
  }
}
