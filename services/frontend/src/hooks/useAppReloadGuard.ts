import { useEffect, useRef } from 'react'
import { registerAppReloadGuard } from '../utils/appReloadGuards'

export function useAppReloadGuard(blocked: boolean, message: string): void {
  const current = useRef<string | null>(null)
  current.current = blocked ? message : null
  useEffect(() => registerAppReloadGuard(() => current.current), [])
}
