import { useEffect, useRef } from 'react'
import { attachLoginOrbit } from './loginOrbitAnimation'

export function LoginOrbit({ rejected }: { rejected: boolean }) {
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const orbitRef = useRef<ReturnType<typeof attachLoginOrbit>>(null)

  useEffect(() => {
    const canvas = canvasRef.current
    const container = canvas?.parentElement
    if (!canvas || !container) return
    const orbit = attachLoginOrbit(container, canvas)
    orbitRef.current = orbit
    return () => {
      orbit?.dispose()
      orbitRef.current = null
    }
  }, [])

  useEffect(() => {
    orbitRef.current?.setRejected(rejected)
  }, [rejected])

  return <canvas ref={canvasRef} aria-hidden="true" data-login-orbit className="pointer-events-none absolute inset-0 z-[1] h-full w-full" />
}
