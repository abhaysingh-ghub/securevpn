import { CheckCircle2, AlertCircle } from 'lucide-react'
import { useLayoutEffect, useState } from 'react'

export function RefreshToast({ message, error = false }: { message: string | null; error?: boolean }) {
  const [position, setPosition] = useState<{ left: number; top: number } | null>(null)
  useLayoutEffect(() => {
    if (!message) return
    const placeBelowRefresh = () => {
      const button = document.getElementById('zvpn-manual-refresh')
      if (!button) return
      const bounds = button.getBoundingClientRect()
      // Align with the upper Refresh button; keep the compact popup on screen.
      const width = Math.min(240, window.innerWidth - 40)
      setPosition({ left: Math.max(20, Math.min(bounds.left, window.innerWidth - width - 20)), top: bounds.bottom + 28 })
    }
    placeBelowRefresh()
    window.addEventListener('resize', placeBelowRefresh)
    window.addEventListener('scroll', placeBelowRefresh, true)
    return () => {
      window.removeEventListener('resize', placeBelowRefresh)
      window.removeEventListener('scroll', placeBelowRefresh, true)
    }
  }, [message])
  if (!message || !position) return null
  const Icon = error ? AlertCircle : CheckCircle2
  return (
    <div role={error ? 'alert' : 'status'} aria-atomic="true"
      style={position}
      className={`fixed z-50 flex w-60 max-w-[calc(100vw-2.5rem)] items-center gap-2 rounded-lg border bg-panel px-4 py-3 text-sm shadow-lg ${error ? 'border-danger/30 text-danger' : 'border-online/30 text-online'}`}>
      <Icon size={18} className="shrink-0" aria-hidden="true" />
      <span>{message}</span>
    </div>
  )
}
