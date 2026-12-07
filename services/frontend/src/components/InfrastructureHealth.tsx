import { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { getInfrastructure, infrastructureKey, type InfrastructureService } from '../api/infrastructure'

const unavailable = 'Unavailable'
const gibibytes = (value: number) => (value / 1024 ** 3).toFixed(1)
const capacity = (used: number, total: number) => `${gibibytes(used)} / ${gibibytes(total)} GiB`
const titleCase = (value: string) => value.charAt(0).toUpperCase() + value.slice(1)

function ServiceState({ service }: { service: InfrastructureService }) {
  const running = service.state === 'running'
  const color = running && service.health === 'healthy' ? 'bg-online'
    : service.health === 'unhealthy' || ['dead', 'exited', 'missing'].includes(service.state) ? 'bg-danger'
      : 'bg-mute'
  return <span className="inline-flex items-center gap-1.5">
    <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${color}`} />
    {titleCase(service.state)}
  </span>
}

export function InfrastructureHealth({ fullPage = false }: { fullPage?: boolean }) {
  const query = useQuery({ queryKey: infrastructureKey, queryFn: getInfrastructure, retry: false, refetchInterval: 10000 })
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [])

  const snapshot = query.data
  const collectedAt = Date.parse(snapshot?.collected_at ?? '')
  const serverTime = Date.parse(snapshot?.server_time_utc ?? '')
  const age = serverTime - collectedAt + Math.max(0, now - query.dataUpdatedAt)
  const stale = query.isError || !snapshot || snapshot.stale
    || !Number.isFinite(age) || age > snapshot.interval_seconds * 2000
  const host = stale ? null : snapshot?.host
  const services = stale ? null : snapshot?.services
  const running = services?.filter(service => service.state === 'running').length
  const hostMetrics = host ? [
    ['CPU', `${host.cpu_percent == null ? unavailable : `${host.cpu_percent.toFixed(1)}%`} · ${host.cpu_cores ?? '—'} vCPUs`],
    ['RAM used / total', capacity(host.memory_used_bytes, host.memory_total_bytes)],
    ['Disk used / total', capacity(host.disk_used_bytes, host.disk_total_bytes)],
    ['Uptime', `${Math.floor(host.uptime_seconds / 86400)}d ${Math.floor(host.uptime_seconds % 86400 / 3600)}h ${Math.floor(host.uptime_seconds % 3600 / 60)}m`],
  ] : []

  return <article className="min-w-0 rounded-lg border border-edge bg-panel p-4 vx-surface">
    <header className="mb-4 flex flex-wrap items-start justify-between gap-2">
      <div>
        <h3 className="font-semibold text-ink">{fullPage ? 'Ubuntu VPN server' : 'Infrastructure Health'}</h3>
        {host && <p className="mt-1 text-sm text-mute">{host.hostname} · {host.os_name}</p>}
      </div>
      {!fullPage && <Link to="/infrastructure" className="text-xs font-medium text-action">View infrastructure →</Link>}
    </header>

    {query.isPending ? <p role="status" className="text-sm text-mute">Loading infrastructure…</p>
      : stale ? <p role="status" className="text-sm text-mute">Live monitoring unavailable or stale.</p>
        : <>
          {fullPage && <dl className="mb-4 flex flex-wrap gap-x-8 gap-y-2 text-sm">
            <div><dt className="text-mute">Local IP</dt><dd className="font-mono">{host?.addresses.join(' · ') || unavailable}</dd></div>
            <div><dt className="text-mute">VPN endpoint</dt><dd className="font-mono">{snapshot?.vpn_endpoint ?? unavailable}</dd></div>
          </dl>}
          <dl className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
            {hostMetrics.map(([label, value]) => <div key={label} className="rounded-md border border-edge bg-raise p-3">
              <dt className="text-xs text-mute">{label}</dt><dd className="mt-1 font-mono text-sm font-semibold text-ink">{value}</dd>
            </div>)}
          </dl>

          <section className="mt-5">
            <h4 className="font-semibold text-ink">SECUREVPN Docker services</h4>
            {!services ? <p role="status" className="mt-1 text-sm text-mute">Docker status unavailable.</p> : <>
              <p className="mt-1 text-xs text-mute">{running} of {services.length} running</p>
              <div className="mt-2 overflow-x-auto">
                <table className="vx-resource-table w-full text-left text-xs" aria-label="SECUREVPN Docker services">
                  <thead><tr><th>Service</th><th>State</th><th>Health check</th>{fullPage && <th>Restarts</th>}</tr></thead>
                  <tbody>{services.map(service => <tr key={service.name}>
                    <td className="font-medium text-ink">{service.name}</td>
                    <td><ServiceState service={service} /></td>
                    <td>{service.health ? titleCase(service.health) : service.state === 'running' ? 'No health check' : '—'}</td>
                    {fullPage && <td>{service.restarts ?? '—'}</td>}
                  </tr>)}</tbody>
                </table>
              </div>
            </>}
          </section>
        </>}
    <p className="mt-3 text-xs text-mute">Last checked: {Number.isFinite(collectedAt)
      ? new Date(collectedAt).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' }) + ' IST' : unavailable}</p>
  </article>
}
