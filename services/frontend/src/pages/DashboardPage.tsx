import { Activity, AlertCircle, Radio, UsersRound, Sparkles, Download } from 'lucide-react'
import { InfrastructureHealth } from '../components/InfrastructureHealth'
import {
  useQuery,
} from '@tanstack/react-query'
import type {
  LucideIcon,
} from 'lucide-react'
import {
  dashboardQueryKeys,
  getDashboardRecentActivity,
  getDashboardSummary,
  type DashboardActivityItem,
} from '../api/dashboard'
import { useCurrentUser } from '../auth/useCurrentUser'
import { useVpnUserRuntime } from '../hooks/useVpnUserRuntime'
import { countConnections } from './dashboardConnections'

type DashboardCard = {
  label: string
  value: string
  description: string
  icon: LucideIcon
  iconStyle: string
  unavailable?: boolean
}

const ACTIVITY_LIMIT = 8

export function DashboardPage() {
  const summary = useQuery({
    queryKey:
      dashboardQueryKeys.summary,

    queryFn:
      getDashboardSummary,

    retry: false,

    refetchOnWindowFocus: true,
  })

  const recentActivity = useQuery({
    queryKey:
      dashboardQueryKeys
        .recentActivity(
          ACTIVITY_LIMIT,
        ),

    queryFn: () =>
      getDashboardRecentActivity(
        ACTIVITY_LIMIT,
      ),

    retry: false,

    refetchOnWindowFocus: true,
  })

  const currentUser = useCurrentUser()
  const canViewRuntime = currentUser.data?.user.permissions.includes('vpn_user.view') ?? false
  const runtime = useVpnUserRuntime('', canViewRuntime)
  const counts = countConnections(runtime.connections)
  const runtimeUnavailable = !canViewRuntime || runtime.query.isError
  const runtimeValue = (count: number) => runtimeUnavailable ? 'Unavailable' : runtime.query.isPending ? '—' : String(count)
  const runtimeDescription = runtimeUnavailable ? 'Runtime counts unavailable' : runtime.query.isPending ? 'Loading runtime status' : counts.unknown ? counts.unknown + ' users have Unknown telemetry' : 'Based on current runtime telemetry'
  const data = summary.isError ? undefined : summary.data

  const loadingValue =
    summary.isPending
      ? '—'
      : 'Unavailable'

  const cards: DashboardCard[] = [
    { label: 'Total VPN Users', value: data ? String(data.kpis.total_vpn_users) : loadingValue, description: data ? 'Current VPN users' : getLoadDescription(summary.isPending), icon: UsersRound, iconStyle: 'bg-warn/10 text-warn ring-warn/30' },
    { label: 'Active Users', value: runtimeValue(counts.active), description: runtimeDescription, icon: Radio, unavailable: runtimeUnavailable, iconStyle: 'bg-online/10 text-online ring-online/30' },
    { label: 'Disconnected Users', value: runtimeValue(counts.disconnected), description: runtimeDescription, icon: Activity, unavailable: runtimeUnavailable, iconStyle: 'bg-danger/10 text-danger ring-danger/30' },
  ]

  return (
    <section>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="whitespace-nowrap font-mono text-2xl font-bold uppercase tracking-[0.03em] text-ink">
          OVERVIEW DASHBOARD
        </h2>
        <a href="/api/v1/dashboard/setup-guide/download" download="Whizhack VPN Setup Guide.pdf"
          className="vx-guide-download inline-flex shrink-0 items-center gap-2.5 rounded-lg border border-action/40 bg-panel px-3 py-2 text-left transition hover:border-action hover:bg-action/5 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-action">
          <Sparkles size={18} className="shrink-0 text-action motion-safe:animate-pulse" aria-hidden="true" />
          <span><span className="block text-xs font-semibold text-ink">Whizhack VPN Client Setup Document</span><span className="mt-0.5 block text-[10px] text-action">Click here to download the file</span></span>
          <Download size={16} className="shrink-0 text-action" aria-hidden="true" />
        </a>
      </div>

      {summary.isError && (
        <div
          role="alert"
          className="mt-5 flex items-start gap-3 rounded-md border border-warn/30 bg-warn/10 px-4 py-3 text-sm text-warn"
        >
          <AlertCircle
            size={18}
            className="mt-0.5 shrink-0"
            aria-hidden="true"
          />

          <div>
            <p className="font-medium">
              Dashboard summary temporarily unavailable
            </p>

            <p className="mt-0.5 text-warn">
              KPI values are not being estimated.
              Use Refresh to retry.
            </p>
          </div>
        </div>
      )}

      <div className="mt-5 grid max-w-3xl gap-3 sm:grid-cols-3">
        {cards.map(
          (card) => {
            const Icon = card.icon

            return (
              <article
                key={card.label}
                className="rounded-lg border border-edge bg-panel p-4 vx-surface"
              >
                <div className="flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <p className="font-mono text-[10px] uppercase tracking-[0.12em] text-mute">
                      {card.label}
                    </p>

                    <p
                      className={[
                        'mt-1 font-mono font-bold tracking-tight',
                        card.unavailable
                          ? 'text-xl text-mute'
                          : 'text-3xl text-ink',
                      ].join(' ')}
                    >
                      {card.value}
                    </p>

                    <p className="mt-1 text-xs leading-4 text-mute">
                      {card.description}
                    </p>
                  </div>

                  <div className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-md ring-1 motion-safe:animate-pulse ${card.iconStyle}`}>
                    <Icon
                      size={18}
                      aria-hidden="true"
                    />
                  </div>
                </div>
              </article>
            )
          },
        )}
      </div>

      <div className="mt-5 grid max-w-[1400px] items-start gap-3 xl:grid-cols-[minmax(0,2.2fr)_minmax(0,1fr)]">
        <InfrastructureHealth />
        <article className="vx-activity-compact min-w-0 rounded-lg border border-edge bg-panel p-3 vx-surface">
          <h3 className="text-center font-semibold text-ink">Recent Activity</h3>
          <div className="mt-2 max-h-[390px] overflow-auto">
            <table className="w-full border-collapse text-left text-xs" aria-label="Recent administrator activity">
              <tbody>{recentActivity.data?.items.map(item=><ActivityRow key={item.id} item={item} />)}</tbody>
            </table>
            {recentActivity.isPending && <p className="p-4 text-mute">Loading recent activity…</p>}
            {recentActivity.isError && <p role="alert" className="p-4 text-mute">Recent activity unavailable.</p>}
            {!recentActivity.isPending && !recentActivity.isError && !recentActivity.data?.items.length && <p className="p-4 text-mute">No recent administrator activity.</p>}
          </div>
        </article>
      </div>
    </section>
  )
}

function ActivityRow({item}:{item:DashboardActivityItem}) {
  const title=item.action==='auth.login' ? 'Administrator (Sign In)' : item.action==='auth.logout' ? 'Administrator (Sign Out)' : item.title
  const result=item.result.toLowerCase()
  const success=result==='success', failure=['failure','failed','denied'].includes(result)
  const label=success ? 'Success' : failure ? 'Failure' : result==='pending' ? 'Pending' : 'Unknown'
  return <tr><td className="border border-edge p-3 align-top">
    <div className="flex items-center justify-between gap-2">
      <div className="min-w-0"><div className="font-medium text-ink">{title}</div><div className="mt-0.5 flex flex-wrap gap-x-2 text-[10px] text-mute"><span>{item.actor}{item.source_ip ? ' · '+item.source_ip : ''}</span><span>{formatActivityTime(item.created_at)}</span></div></div>
      <span className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-semibold ${success ? 'bg-online/10 text-online' : failure ? 'bg-danger/10 text-danger' : 'bg-warn/10 text-warn'}`}>{label}</span>
    </div>
  </td></tr>
}

function formatActivityTime(
  value: string,
) {
  const normalized =
    value.includes('T')
      ? value
      : value.replace(
          ' ',
          'T',
        )

  const date =
    new Date(normalized)

  if (
    Number.isNaN(
      date.getTime(),
    )
  ) {
    return 'Time unavailable'
  }

  const formatted =
    new Intl.DateTimeFormat(
      'en-IN',
      {
        timeZone:
          'Asia/Kolkata',

        day:
          '2-digit',

        month:
          'short',

        hour:
          '2-digit',

        minute:
          '2-digit',

        hour12:
          true,
      },
    )
      .format(date)
      .replace(
        /\b(am|pm)\b/gi,
        (marker) =>
          marker.toUpperCase(),
      )

  return `${formatted} IST`
}

function getLoadDescription(
  pending: boolean,
) {
  return pending
    ? 'Loading from backend'
    : 'Backend data unavailable'
}
