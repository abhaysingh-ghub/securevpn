import { useEffect, useRef, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { getInfrastructure, infrastructureKey, type InfrastructureComponent, type Resources } from '../api/infrastructure'

const unavailable='Unavailable'
function bytes(value?:number|null):string {
  if(value==null || !Number.isFinite(value)) return unavailable
  const units=['B','KiB','MiB','GiB','TiB'];let n=value,i=0
  while(n>=1024 && i<units.length-1){n/=1024;i++}
  return `${n.toLocaleString('en-IN',{maximumFractionDigits:i>0 ? 2 : 0})} ${units[i]}`
}
const percent=(n?:number|null)=>n==null ? unavailable : `${n.toFixed(1)}%`
const rate=(n?:number|null)=>n==null ? unavailable : `${bytes(n)}/s`
const capacity=(used?:number|null,total?:number|null)=>used==null || total==null ? unavailable : `${bytes(used)} / ${bytes(total)}`
function duration(n?:number|null){if(n==null)return unavailable;return `${Math.floor(n/86400)}d ${Math.floor(n%86400/3600)}h ${Math.floor(n%3600/60)}m`}

function Status({value}:{value:string}) {
  return <span className="inline-flex items-center gap-1.5 whitespace-nowrap"><span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${value==='healthy' ? 'bg-online motion-safe:animate-pulse' : value==='unhealthy' ? 'bg-danger motion-safe:animate-pulse' : 'bg-mute'}`} />{value==='healthy' ? 'Healthy' : value==='unhealthy' ? 'Unhealthy' : 'Unknown'}</span>
}
function DetailBox({title,children}:{title:string;children:ReactNode}) {
  return <section className="min-w-0 rounded-md border border-edge bg-panel p-3"><h4 className="mb-2 font-semibold text-ink">{title}</h4>{children}</section>
}
function Fields({items}:{items:[string,ReactNode][]}) {
  return <dl className="space-y-1.5 text-xs">{items.map(([label,value])=><div key={label} className="grid grid-cols-[105px_minmax(0,1fr)] gap-2"><dt className="text-mute">{label}</dt><dd className="break-words text-ink">{value}</dd></div>)}</dl>
}

export function InfrastructureHealth({fullPage=false}:{fullPage?:boolean}) {
  const query=useQuery({queryKey:infrastructureKey,queryFn:getInfrastructure,retry:false,refetchInterval:10000})
  const [now,setNow]=useState(()=>performance.now())
  const receivedAt=useRef(performance.now())
  useEffect(()=>{receivedAt.current=performance.now()},[query.dataUpdatedAt])
  useEffect(()=>{const timer=setInterval(()=>setNow(performance.now()),1000);return ()=>clearInterval(timer)},[])
  const at=Date.parse(query.data?.collected_at ?? '')
  const serverAt=Date.parse(query.data?.server_time_utc ?? '')
  const elapsed=Math.max(0,now-receivedAt.current)
  const age=serverAt-at+elapsed
  const stale=query.isError || query.data?.stale || !Number.isFinite(age) || age>20000 || age< -5000
  const components=query.data?.components ?? []
  const status=(c?:InfrastructureComponent)=>stale || !c ? 'unknown' : c.status
  const resource=(c?:InfrastructureComponent):Resources|undefined=>{
    const r=c?.resources
    const resourceAge=serverAt-Date.parse(r?.measured_at ?? '')+elapsed
    return !stale && Number.isFinite(resourceAge) && resourceAge>= -5000 && resourceAge<=20000 ? r : undefined
  }
  const host=components.find(c=>c.id==='esxi'),vm=components.find(c=>c.id==='vm')
  const h=resource(host),v=resource(vm)
  const containerMemory=(r?:Resources)=>r?.memory_used_bytes==null ? unavailable : `${bytes(r.memory_used_bytes)} / ${r.memory_limit_bytes==null ? 'No limit' : bytes(r.memory_limit_bytes)}`
  return <article className={`min-w-0 rounded-lg border border-edge bg-panel p-4 vx-surface ${fullPage ? 'vx-resource-details' : 'vx-infrastructure-compact vx-resource-summary'}`}>
    <div className="vx-infrastructure-heading relative mb-3 flex flex-wrap items-start justify-between gap-1">
      <div className="w-full text-center"><h3 className="font-semibold text-ink">Infrastructure Health</h3>
        <p className="mt-1 text-xs text-mute">{query.isPending ? 'Loading health checks…' : stale ? 'Live monitoring unavailable or stale' : `${query.data?.running_containers == null ? 'Unknown' : String(query.data.running_containers).padStart(2,'0')} Containers Running (Updates in every 10 Seconds)`}</p></div>
      {!fullPage && <Link to="/infrastructure" className="vx-infrastructure-link text-[10px] font-medium text-action">View infrastructure →</Link>}
    </div>
    {!fullPage ? <>
      <div className="overflow-x-auto"><table className="w-full min-w-[670px] border-collapse text-left text-[11px]" aria-label="Infrastructure health">
        <thead className="bg-raise text-center text-dim"><tr><th>Component</th><th>Status</th><th>CPU</th><th>RAM used / total or limit</th><th>Disk used / total</th></tr></thead>
        <tbody>{components.map(c=>{const r=resource(c),container=c.kind==='Container',nic=c.kind==='Physical NIC';return <tr key={c.id}>
          <td className="font-medium text-ink">{c.name}{container ? ' (Container)' : ''}</td>
          <td><Status value={status(c)} /></td><td className="whitespace-nowrap">{nic ? '—' : percent(r?.cpu_percent)}</td>
          <td className="whitespace-nowrap">{nic ? '—' : container ? containerMemory(r) : capacity(r?.memory_used_bytes,r?.memory_total_bytes)}</td>
          <td className="whitespace-nowrap">{nic ? '—' : container ? 'Shared VM disk' : capacity(r?.disk_used_bytes,r?.disk_total_bytes)}</td>
        </tr>})}</tbody>
      </table></div>
      <p className="mt-2 text-[10px] text-mute">Host/VM: RAM used / total. Containers: RAM used / configured limit. CPU 100% = one core for containers. ESXi disk = accessible datastores; VM disk = root filesystem.</p>
    </> : <>
      <div className="mb-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">{[
        ['ESXi CPU',percent(h?.cpu_percent)],['ESXi RAM',capacity(h?.memory_used_bytes,h?.memory_total_bytes)],
        ['VM CPU',percent(v?.cpu_percent)],['VM RAM',capacity(v?.memory_used_bytes,v?.memory_total_bytes)],
      ].map(([label,value])=><div key={label} className="rounded-md border border-edge bg-raise p-3 text-center"><p className="text-xs text-mute">{label}</p><p className="mt-1 font-mono text-lg font-bold text-ink">{value}</p></div>)}</div>
      <div className="grid gap-3 xl:grid-cols-2">
        <DetailBox title="ESXi Server · 10.0.44.23"><Fields items={[
          ['Service',<Status value={status(host)} />],['Processor',h?.cpu_model ?? unavailable],
          ['CPU capacity',h ? `${h.cpu_sockets ?? '—'} sockets · ${h.cpu_cores ?? '—'} cores · ${h.cpu_threads ?? '—'} threads` : unavailable],
          ['CPU usage',h?.cpu_used_mhz==null ? unavailable : `${h.cpu_used_mhz.toFixed(0)} / ${h.cpu_capacity_mhz?.toFixed(0) ?? '—'} MHz (${percent(h.cpu_percent)})`],
          ['RAM',capacity(h?.memory_used_bytes,h?.memory_total_bytes)],['RAM available',bytes(h?.memory_available_bytes)],
          ['Datastores',capacity(h?.disk_used_bytes,h?.disk_total_bytes)],['Uptime',duration(h?.uptime_seconds)],
          ['Hardware sensors',h?.hardware_sensors ?? unavailable],
        ]} /></DetailBox>
        <DetailBox title="VPN Virtual Machine"><Fields items={[
          ['Service',<Status value={status(vm)} />],['Processor',v?.cpu_model ?? unavailable],
          ['CPU',v ? `${v.cpu_cores ?? '—'} vCPUs · ${percent(v.cpu_percent)}` : unavailable],
          ['RAM',capacity(v?.memory_used_bytes,v?.memory_total_bytes)],['RAM available',bytes(v?.memory_available_bytes)],
          ['Root filesystem',capacity(v?.disk_used_bytes,v?.disk_total_bytes)],
          ['Disk read / write',`${rate(v?.disk_read_bps)} / ${rate(v?.disk_write_bps)}`],
          ['Network RX / TX',`${rate(v?.network_rx_bps)} / ${rate(v?.network_tx_bps)}`],['Uptime',duration(v?.uptime_seconds)],
        ]} /></DetailBox>
      </div>
      <div className="mt-3 grid gap-3 xl:grid-cols-2"><DetailBox title="ESXi datastores"><div className="overflow-x-auto"><table className="vx-resource-table w-full text-left text-xs" aria-label="ESXi datastores"><thead><tr><th>Datastore</th><th>Used / total</th><th>Available</th><th>Access</th></tr></thead><tbody>{h?.datastores?.map(d=><tr key={d.name}><td>{d.name}</td><td>{capacity(d.used_bytes,d.total_bytes)}</td><td>{bytes(d.available_bytes)}</td><td>{d.accessible ? 'Accessible' : 'Unavailable'}</td></tr>)}</tbody></table>{!h?.datastores?.length && <p className="text-xs text-mute">Datastore measurements unavailable.</p>}</div></DetailBox>
      <DetailBox title="VM filesystems"><div className="overflow-x-auto"><table className="vx-resource-table w-full text-left text-xs" aria-label="VM filesystems"><thead><tr><th>Mount</th><th>Used / total</th><th>Available to applications</th></tr></thead><tbody>{v?.filesystems?.map(f=><tr key={f.path}><td>{f.path}</td><td>{capacity(f.used_bytes,f.total_bytes)}</td><td>{bytes(f.available_bytes)}</td></tr>)}</tbody></table></div></DetailBox></div>
      <section className="mt-4"><h4 className="mb-2 font-semibold text-ink">Physical LAN ports</h4><div className="space-y-2">{components.filter(c=>c.kind==='Physical NIC').map(c=><div key={c.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-md border border-edge p-2 text-xs"><span className="font-medium">{c.name}</span><Status value={status(c)} /><span className="text-mute">{stale ? unavailable : c.detail}</span></div>)}</div></section>
      <section className="mt-4"><h4 className="mb-2 font-semibold text-ink">Container Resource Details</h4><div className="overflow-x-auto"><table className="vx-resource-table w-full min-w-[1000px] text-left text-xs" aria-label="Container resource details"><thead><tr><th>Container / IP</th><th>CPU</th><th>RAM used / limit</th><th>Network RX / TX</th><th>Disk read / write</th><th>Uptime / restarts</th><th>Health</th></tr></thead><tbody>{components.filter(c=>c.kind==='Container').map(c=>{const r=resource(c);return <tr key={c.id}>
        <td><span className="font-medium">{c.name}</span><div className="mt-1 font-mono text-[10px] text-mute">{c.addresses.join(' · ')}</div></td><td>{percent(r?.cpu_percent)}<div className="text-[10px] text-mute">{r ? r.cpu_limit_cores ? `${r.cpu_limit_cores} core limit` : 'No CPU limit' : ''}</div></td>
        <td>{containerMemory(r)}</td><td>{rate(r?.network_rx_bps)} / {rate(r?.network_tx_bps)}{r?.shared_network && <div className="text-[10px] text-mute">Shared network namespace</div>}</td>
        <td>{rate(r?.disk_read_bps)} / {rate(r?.disk_write_bps)}<div className="text-[10px] text-mute">Shared VM storage</div></td><td>{duration(r?.uptime_seconds)} / {r?.restarts ?? '—'}</td>
        <td><Status value={status(c)} /><div className="mt-1 max-w-48 text-[10px] text-mute">{stale ? unavailable : c.detail}</div></td>
      </tr>})}</tbody></table></div><p className="mt-2 text-[10px] text-mute">CPU 100% equals one core; container CPU can exceed 100%. Rates use raw Docker counters and average the last sampling interval. Shared network counters must not be added twice. Container resources are included in VM usage.</p></section>
    </>}
    {!query.data && <p role="status" className="py-4 text-xs text-mute">{query.isPending ? 'Loading infrastructure…' : 'Unable to load infrastructure checks.'}</p>}
    <p className="mt-3 text-[10px] text-mute">Last checked: {Number.isFinite(at) ? new Date(at).toLocaleString('en-IN',{timeZone:'Asia/Kolkata',hour12:true}).replace(/\b(am|pm)\b/gi,value=>value.toUpperCase())+' IST' : unavailable}</p>
  </article>
}
