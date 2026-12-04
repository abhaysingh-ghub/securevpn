export type FrontendUpdate = 'current' | 'available' | 'unavailable'

export function frontendAssets(doc: Document, baseUrl: string): string[] {
  const origin = new URL(baseUrl).origin
  return Array.from(doc.querySelectorAll('script[type="module"][src],link[rel="stylesheet"][href]'))
    .map(node => node.getAttribute('src') ?? node.getAttribute('href'))
    .filter((value): value is string => Boolean(value))
    .map(value => new URL(value, baseUrl))
    .filter(url => url.origin === origin && url.pathname.startsWith('/assets/'))
    .map(url => url.href)
    .sort()
}

// Read the deployed entry document without executing it or using the browser cache.
// Compare both JS and CSS, including releases that change styles only.
export async function checkFrontendUpdate(): Promise<FrontendUpdate> {
  try {
    const url = new URL('/index.html', window.location.origin)
    url.searchParams.set('refresh', String(Date.now()))
    const response = await fetch(url.href, {
      cache: 'no-store', credentials: 'same-origin', redirect: 'error',
      headers: { Accept: 'text/html' }, signal: AbortSignal.timeout(8000),
    })
    if (!response.ok || !response.headers.get('content-type')?.includes('text/html')) return 'unavailable'
    const latest = new DOMParser().parseFromString(await response.text(), 'text/html')
    const loadedAssets = frontendAssets(document, window.location.origin)
    const latestAssets = frontendAssets(latest, window.location.origin)
    if (!loadedAssets.length || !latestAssets.length) return 'unavailable'
    return JSON.stringify(loadedAssets) === JSON.stringify(latestAssets) ? 'current' : 'available'
  } catch {
    return 'unavailable'
  }
}

export function manualRefreshResult(complete: boolean, update: FrontendUpdate, blocker: string | null): {
  reload: boolean; error: boolean; message: string
} {
  if (!complete) return { reload: false, error: true, message: 'Refresh incomplete. Some data could not be loaded. Please try again.' }
  if (update === 'unavailable') return { reload: false, error: true, message: 'Data refreshed, but the app update check failed. Try Refresh again.' }
  if (update === 'available' && blocker) return { reload: false, error: false, message: 'Data refreshed. An app update is available. ' + blocker }
  if (update === 'available') return { reload: true, error: false, message: 'Loading the latest app version…' }
  return { reload: false, error: false, message: 'Refresh Successfully' }
}
