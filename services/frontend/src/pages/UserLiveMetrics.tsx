import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { getEndpointHistory, getDailyUsage, vpnUsersQueryKeys, type VpnUserListItem } from '../api/vpnUsers'

export function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value) || value < 0) return '—'
  const units = ['B','KiB','MiB','GiB','TiB','PiB']
  let i = 0
  while (value >= 1024 && i < units.length-1) { value /= 1024; i++ }
  return `${value.toLocaleString('en-IN',{maximumFractionDigits:i ? 2 : 0})} ${units[i]}`
}

function ist(value: string | null) {
  return value ? new Date(value).toLocaleString('en-IN',{timeZone:'Asia/Kolkata',hour12:true}).replace(/\b(am|pm)\b/gi,period=>period.toUpperCase()) + ' IST' : 'Not observed'
}

export function PublicEndpointCell({user, active, failed, now}: {user:VpnUserListItem; active:boolean; failed:boolean; now:number}) {
  const [open,setOpen] = useState(false)
  const [beforeId,setBeforeId] = useState<number | undefined>()
  const history = useQuery({
    queryKey:[...vpnUsersQueryKeys.all,'endpoint-history',user.id,beforeId ?? null],
    queryFn:()=>getEndpointHistory(user.id,beforeId), enabled:open, retry:false,
  })
  const m=user.live_metrics, g=m?.location
  if (!m?.public_ip) return <span className="text-xs text-mute">Not observed</span>
  const location = [g?.region,g?.country ? `(${g.country})` : ''].filter(Boolean).join(' ')
  const sampled=Date.parse(m.traffic.sampled_at ?? '')
  const current=active && !failed && m.traffic.available && now>=sampled && now-sampled<=20000
  return <div className="min-w-52 max-w-80 text-xs leading-5">
    <div className="font-mono font-semibold text-ink">{m.public_ip}</div>
    <div className="text-dim">{location || (g?.status==='pending' ? 'Location lookup pending' : 'Location unavailable')}</div>
    <div className="text-dim">ISP: {g?.organization || 'Unavailable'}{g?.asn ? ` · AS${g.asn}` : ''}</div>
    {!current && <div className="text-[11px] text-warn">Last known{failed ? ' · telemetry unavailable' : ''}</div>}
    <details onToggle={e=>setOpen(e.currentTarget.open)}>
      <summary className="cursor-pointer text-accent">Details / IP history</summary>
      <div className="mt-1 space-y-1 rounded-lg border border-edge bg-raise p-2 text-dim">
        <div>Last traffic/handshake observed: {ist(m.endpoint_seen_at)}</div>
        <div>City: {g?.city || 'Unavailable'}</div>
        {history.isPending && <div>Loading history…</div>}
        {history.isError && <div role="alert">Unable to load history.</div>}
        {history.data?.items.map(event=><div key={event.id} className="border-t border-edge pt-1">
          <div>{ist(event.observed_at)}</div>
          <div className="break-all font-mono">{event.previous_ip ? `${event.previous_ip} → ` : 'First observed: '}{event.public_ip}</div>
          <div>{[event.region,event.country,event.organization].filter(Boolean).join(' · ')}</div>
        </div>)}
        {history.data?.items.length===0 && <div>No recorded IP changes.</div>}
        <div className="flex gap-3">
          {beforeId && <button type="button" onClick={()=>setBeforeId(undefined)} className="text-accent">Latest</button>}
          {history.data?.has_more && <button type="button" onClick={()=>setBeforeId(history.data?.next_before_id ?? undefined)} className="text-accent">Older observations</button>}
        </div>
        <div className="text-[10px]">History begins when monitoring was enabled. Location uses cached lookup data.</div>
      </div>
    </details>
  </div>
}

export function TrafficCell({user, now, failed}: {user:VpnUserListItem; now:number; failed:boolean}) {
  const t=user.live_metrics?.traffic
  const at=Date.parse(t?.sampled_at ?? '')
  const fresh=!failed && t?.available && Number.isFinite(at) && now>=at && now-at<=20000
  const totalsFresh=!failed && user.runtime.telemetry_available
  return <div className="min-w-44 text-xs leading-5" title="Server perspective: RX = user upload; TX = user download. Totals are WireGuard peer counters, which reset when the peer/interface is recreated. Rates average the last sample interval; unavailable after a reset until another sample.">
    <div><span className="font-semibold text-online">RX ↑</span> {formatBytes(user.runtime.rx_bytes_total)}</div>
    <div><span className="font-semibold text-accent">TX ↓</span> {formatBytes(user.runtime.tx_bytes_total)}</div>
    <div className="text-[11px] text-mute">{fresh ? `RX ${formatBytes(t?.rx_bytes_per_second)}/s · TX ${formatBytes(t?.tx_bytes_per_second)}/s` : 'Live rate unavailable'}</div>
    <div className="text-[10px] text-mute">{totalsFresh ? 'Totals since peer counter reset' : 'Last recorded totals'}</div>
    <DailyUsageHistory userId={user.id} />
  </div>
}

function DailyUsageHistory({userId}:{userId:string}) {
  const [open,setOpen]=useState(false)
  const query=useQuery({queryKey:[...vpnUsersQueryKeys.all,'daily-usage',userId],
    queryFn:()=>getDailyUsage(userId),enabled:open,retry:false})
  return <details className="mt-1" onToggle={e=>setOpen(e.currentTarget.open)}>
    <summary className="cursor-pointer text-accent">Daily Usage History</summary>
    <div className="mt-2 max-w-full overflow-x-auto rounded-lg border border-edge bg-raise p-3 text-dim" title="Daily usage in IST, independent of the current WireGuard counter total above.">
      <div className="mb-2 font-semibold">Today + previous 3 dates · IST</div>
      {query.isPending && <div>Loading daily usage…</div>}
      {query.isError && <div role="alert">Unable to load daily usage. <button type="button" onClick={()=>void query.refetch()} className="text-accent">Retry</button></div>}
      {query.data && <>
        <table className="min-w-[300px] w-full border-collapse text-left text-[11px]" aria-label="Daily VPN data consumption">
          <thead><tr className="border-b border-edge"><th className="py-1 pr-2">Date</th><th className="px-1 py-1">Total RX</th><th className="px-1 py-1">Total TX</th><th className="py-1 pl-1">RX + TX</th></tr></thead>
          <tbody>{query.data.items.map(day=><tr key={day.date} className="border-b border-edge last:border-0">
            <td className="whitespace-nowrap py-2 pr-2 align-top">
              {new Date(`${day.date}T12:00:00+05:30`).toLocaleDateString('en-GB',{timeZone:'Asia/Kolkata',day:'2-digit',month:'short',year:'numeric'})}
              {day.status==='partial' && <div className="text-[10px] text-warn" title="Monitoring began during this date, ended early, or a counter reset/collection gap may have left traffic unmeasured.">Partial record</div>}
              {day.estimated && <div className="text-[10px] text-mute">Midnight estimate</div>}
            </td>
            {day.recorded ? <>
              <td className="px-1 py-2 align-top">{formatBytes(day.rx_bytes)}</td>
              <td className="px-1 py-2 align-top">{formatBytes(day.tx_bytes)}</td>
              <td className="py-2 pl-1 align-top font-semibold">{formatBytes(day.total_bytes)}</td>
            </> : <td colSpan={3} className="py-2 text-mute">No data recorded</td>}
          </tr>)}</tbody>
        </table>
        <div className="mt-2 text-[10px] text-mute">Recording since {ist(query.data.tracking_started_at)}.</div>
        <div className="text-[10px] text-mute">RX = user upload · TX = user download. Daily totals persist across restarts.</div>
      </>}
    </div>
  </details>
}
