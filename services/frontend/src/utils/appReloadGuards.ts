const guards = new Map<symbol, () => string | null>()

export function registerAppReloadGuard(guard: () => string | null): () => void {
  const key = Symbol('app-reload-guard')
  guards.set(key, guard)
  return () => { guards.delete(key) }
}

export function getAppReloadBlocker(): string | null {
  for (const guard of guards.values()) {
    const message = guard()
    if (message) return message
  }
  return null
}
