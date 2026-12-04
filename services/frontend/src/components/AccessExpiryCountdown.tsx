import { useEffect, useState } from 'react'
import type { VpnUserListItem } from '../api/vpnUsers'
import { expiryFullIstLabel, expiryIstLabel, expiryRemaining } from '../api/accessExpiry'

export function AccessExpiryCountdown({ user, serverNow }: { user: VpnUserListItem; serverNow: number }) {
  const [clock, setClock] = useState(serverNow)
  useEffect(() => {
    if (!user.expires_at || user.access_expiry_quarterly) return
    const start = performance.now()
    const tick = () => setClock(serverNow + performance.now() - start)
    tick()
    const timer = window.setInterval(tick, 1000)
    return () => window.clearInterval(timer)
  }, [serverNow, user.expires_at, user.access_expiry_quarterly])
  if (!user.expires_at && !user.access_expired_at) return null
  if (user.access_expired_at) return <div className="mt-2 break-words text-xs text-danger">Access expired · {expiryIstLabel(user.access_expired_at)}</div>
  if (user.access_expiry_quarterly) return <div className="mt-2 break-words text-xs text-accent">VPN Access Expires: {expiryFullIstLabel(user.expires_at!)}</div>
  const left = Date.parse(user.expires_at!) - clock
  const failed = ['failed', 'partial_failed', 'cancelled'].includes(user.expiry_operation_status ?? '')
  return <div className="mt-2 space-y-1 break-words text-xs text-accent">
    <div className="font-mono tabular-nums">{left > 0 ? expiryRemaining(left) : failed ? 'Expiry enforcement needs attention' : 'Expiry reached · disabling access…'}</div>
    <div className="text-mute">Until {expiryIstLabel(user.expires_at!)}</div>
  </div>
}
