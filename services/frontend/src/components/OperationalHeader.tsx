import { ConsoleThemeToggle } from './ConsoleTheme'
import {
  Clock3,
  LogOut,
  RefreshCw,
} from 'lucide-react'
import {
  useEffect,
  useRef,
  useState,
} from 'react'
import {
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'
import {
  useLocation,
  useNavigate,
} from 'react-router-dom'
import {
  getUiCapabilities,
} from '../api/capabilities'
import { ApiError } from '../api/http'
import { dashboardQueryKeys } from '../api/dashboard'
import { vpnUsersQueryKeys } from '../api/vpnUsers'
import { authQueryKeys } from '../auth/queryKeys'
import { useServerClock } from '../hooks/useServerClock'
import { useAutoDismissNotice } from '../hooks/useAutoDismissNotice'
import { refreshDashboard } from './refreshDashboard'
import { checkFrontendUpdate, manualRefreshResult } from '../utils/frontendUpdate'
import { getAppReloadBlocker } from '../utils/appReloadGuards'
import { RefreshToast } from './RefreshToast'

type OperationalHeaderProps = {
  displayName: string
  primaryRole: string
  logoutPending: boolean
  onLogout: () => void
}

type LiveState =
  | 'live'
  | 'stale'
  | 'offline'

const supportedIntervals = [10]

export function OperationalHeader({
  displayName,
  primaryRole,
  logoutPending,
  onLogout,
}: OperationalHeaderProps) {
  const navigate = useNavigate()
  const location = useLocation()
  const queryClient = useQueryClient()
  const refreshLock = useRef(false)
  const mounted = useRef(true)
  const [refreshing, setRefreshing] = useState(false)
  const [refreshNotice, setRefreshNotice] = useState<string | null>(null)
  const [refreshError, setRefreshError] = useState<string | null>(null)
  useAutoDismissNotice(refreshNotice, setRefreshNotice, !refreshing && !refreshError)
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  const pageTitle =
    location.pathname === '/vpn-users'
      ? 'ZEROHACK VPN USERS'
      : location.pathname === '/bulk-imports' ? 'Bulk Users Creation/Deletion'
      : 'ZEROHACK VPN DASHBOARD'

  const [
    autoRefreshSeconds,
    setAutoRefreshSeconds,
  ] = useState<number | false>(10)

  const [
    consecutiveFailures,
    setConsecutiveFailures,
  ] = useState(0)

  const [
    lastSuccessfulServerTime,
    setLastSuccessfulServerTime,
  ] = useState<string | null>(null)

  const [
    countdownAnchorMs,
    setCountdownAnchorMs,
  ] = useState(
    () => Date.now(),
  )

  const refreshInitialized =
    useRef(false)

  const lastDataUpdatedAt =
    useRef(0)

  const lastError =
    useRef<unknown>(null)

  const capabilities = useQuery({
    queryKey: [
      'meta',
      'ui-capabilities',
    ],
    queryFn: getUiCapabilities,
    retry: false,

    refetchInterval:
      autoRefreshSeconds === false
        ? false
        : autoRefreshSeconds * 1000,

    refetchOnWindowFocus: true,
  })

  const timezone =
    capabilities.data?.ui.timezone
    ?? 'Asia/Kolkata'

  const timezoneLabel =
    capabilities.data
      ?.ui.timezone_label
    ?? 'IST'

  const clockTickSeconds =
    capabilities.data
      ?.ui.clock_tick_seconds
    ?? 1

  const serverNow =
    useServerClock(
      capabilities.data
        ?.server_time_utc,
      clockTickSeconds,
      capabilities.dataUpdatedAt,
    )

  useEffect(() => {
    if (
      capabilities.data
      && !refreshInitialized.current
    ) {
      setAutoRefreshSeconds(
        10,
      )

      refreshInitialized.current =
        true

      setCountdownAnchorMs(
        Date.parse(
          capabilities.data
            ?.server_time_utc
            ?? '',
        ),
      )
    }
  }, [capabilities.data])

  useEffect(() => {
    if (
      capabilities.dataUpdatedAt <= 0
      || capabilities.dataUpdatedAt
        === lastDataUpdatedAt.current
      || !capabilities.data
    ) {
      return
    }

    lastDataUpdatedAt.current =
      capabilities.dataUpdatedAt

    setLastSuccessfulServerTime(
      capabilities.data
        .server_time_utc,
    )

    setConsecutiveFailures(0)
    // A manual refresh already waits for all active queries below.
    if (!refreshLock.current) {
    void queryClient.invalidateQueries({ queryKey: ['policy'] })

    if (
      location.pathname === '/vpn-users'
    ) {
      void queryClient.invalidateQueries({
        queryKey:
          vpnUsersQueryKeys.all,
      })
    } else {
      void queryClient.invalidateQueries({
        queryKey:
          dashboardQueryKeys.all,
      })
      void queryClient.invalidateQueries({ queryKey: vpnUsersQueryKeys.all })
    }
    }

    setCountdownAnchorMs(
      Date.now(),
    )
  }, [
    capabilities.data,
    capabilities.dataUpdatedAt,
    location.pathname,
    queryClient,
  ])

  useEffect(() => {
    if (!capabilities.error) {
      lastError.current = null
      return
    }

    if (
      capabilities.error
      === lastError.current
    ) {
      return
    }

    lastError.current =
      capabilities.error

    setConsecutiveFailures(
      (current) => current + 1,
    )

    if (
      capabilities.error
        instanceof ApiError
      && capabilities.error.status
        === 401
    ) {
      queryClient.removeQueries({
        queryKey: authQueryKeys.all,
      })

      navigate(
        '/login',
        { replace: true },
      )
    }
  }, [
    capabilities.error,
    navigate,
    queryClient,
  ])

  const manualRefreshEnabled =
    capabilities.data
      ?.ui
      .refresh
      .manual_refresh_enabled
    ?? true

  const canDisableAutoRefresh =
    capabilities.data
      ?.ui
      .refresh
      .auto_refresh_can_be_disabled
    ?? true

  const lastSyncMs =
    lastSuccessfulServerTime
      ? Date.parse(
          lastSuccessfulServerTime,
        )
      : Number.NaN

  const ageSeconds =
    Number.isNaN(lastSyncMs)
      ? Number.POSITIVE_INFINITY
      : Math.max(
          0,
          (
            serverNow.getTime()
            - lastSyncMs
          ) / 1000,
        )

  const staleAfterSeconds =
    autoRefreshSeconds === false
      ? 300
      : Math.max(
          60,
          autoRefreshSeconds * 2,
        )

  let liveState: LiveState =
    'stale'

  if (
    consecutiveFailures >= 2
    || (
      !capabilities.data
      && capabilities.isError
    )
  ) {
    liveState = 'offline'
  } else if (
    consecutiveFailures === 0
    && capabilities.data
    && ageSeconds
      <= staleAfterSeconds
  ) {
    liveState = 'live'
  }

  const statusStyle =
    getStatusStyle(
      liveState,
    )

  const currentTime =
    formatTime(
      serverNow,
      timezone,
      timezoneLabel,
    )

  const lastSync =
    lastSuccessfulServerTime
      ? formatTime(
          new Date(
            lastSuccessfulServerTime,
          ),
          timezone,
          timezoneLabel,
        )
      : 'Waiting for sync'

  let countdownText =
    'Auto Off'

  if (
    autoRefreshSeconds !== false
  ) {
    const nextRefreshMs =
      countdownAnchorMs
      + autoRefreshSeconds * 1000

    const remaining =
      Math.max(
        0,
        Math.ceil(
          (
            nextRefreshMs
            - serverNow.getTime()
          ) / 1000,
        ),
      )

    countdownText =
      `Next ${remaining}s`
  }

  const handleManualRefresh = async () => {
    if (refreshLock.current) return
    refreshLock.current = true
    setRefreshing(true)
    setRefreshNotice(null)
    setRefreshError(null)
    try {
      const [complete, update] = await Promise.all([refreshDashboard(queryClient), checkFrontendUpdate()])
      if (!mounted.current) return
      const result = manualRefreshResult(complete, update, getAppReloadBlocker())
      if (result.error) setRefreshError(result.message)
      else setRefreshNotice(result.message)
      if (result.reload) window.location.reload()
    } catch {
      if (mounted.current) setRefreshError('Unable to refresh dashboard data. Please try again.')
    } finally {
      // Prevent a late capabilities effect from starting a duplicate refresh.
      const refreshed = queryClient.getQueryState<Awaited<ReturnType<typeof getUiCapabilities>>>(['meta', 'ui-capabilities'])
      lastDataUpdatedAt.current = refreshed?.dataUpdatedAt ?? 0
      refreshLock.current = false
      if (mounted.current) {
        if (refreshed?.status === 'success' && refreshed.data) {
          setLastSuccessfulServerTime(refreshed.data.server_time_utc)
          setConsecutiveFailures(0)
        }
        setRefreshing(false)
        setCountdownAnchorMs(Date.now())
      }
    }
  }

  const handleIntervalChange =
    (
      event:
        React.ChangeEvent<
          HTMLSelectElement
        >,
    ) => {
      const value =
        Number(
          event.target.value,
        )

      setAutoRefreshSeconds(
        value === 0 && canDisableAutoRefresh
          ? false
          : supportedIntervals.includes(value) ? value : 10,
      )

      setCountdownAnchorMs(
        serverNow.getTime(),
      )
    }

  return (
    <>
    <header className="sticky top-0 z-20 flex min-h-20 items-center border-b border-edge bg-panel/85 px-6 py-3 backdrop-blur lg:px-8">
      <div className="flex min-w-0 flex-1 items-center justify-between gap-5">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-2">
          <div className="min-w-0">

          <h1 title={pageTitle} className={`vx-console-title truncate whitespace-nowrap font-mono text-lg ${location.pathname === '/bulk-imports' ? 'normal-case' : 'uppercase'} tracking-[0.04em] text-ink ${location.pathname === '/vpn-users' ? 'font-semibold' : 'font-bold'}`}>
            {pageTitle}
          </h1>
          </div>
          <ConsoleThemeToggle />
        </div>

        <div className="flex min-w-0 items-center gap-2.5">
          <div
            className={[
              'hidden items-center gap-2 rounded-full border px-3 py-1.5 sm:flex',
              statusStyle.container,
            ].join(' ')}
            title={`Synchronization state: ${statusStyle.label}`}
          >
            <span
              className={[
                'h-2 w-2 rounded-full',
                statusStyle.dot,
              ].join(' ')}
            />

            <span
              className={[
                'font-mono text-[11px] font-bold tracking-[0.08em]',
                statusStyle.text,
              ].join(' ')}
            >
              {statusStyle.label}
            </span>
          </div>

          <div className="hidden min-w-40 items-center gap-2 border-l border-edge pl-3 xl:flex">
            <Clock3
              size={17}
              className="shrink-0 text-mute"
              aria-hidden="true"
            />

            <div className="min-w-0">
              <p className="whitespace-nowrap font-mono text-xs font-semibold text-ink">
                {currentTime}
              </p>

              <p className="mt-0.5 whitespace-nowrap font-mono text-[10px] text-mute">
                Last sync {lastSync}
              </p>
            </div>
          </div>

          {manualRefreshEnabled && (
            <button
              id="zvpn-manual-refresh"
              type="button"
              disabled={
                refreshing
              }
              aria-busy={refreshing}
              onClick={
                handleManualRefresh
              }
              className="inline-flex h-10 items-center gap-2 rounded-md border border-edge bg-raise px-3 font-mono text-xs font-medium text-dim transition hover:border-accent/50 hover:text-accent disabled:cursor-not-allowed disabled:opacity-60"
              title="Refresh all dashboard data"
              aria-label="Refresh all dashboard data"
            >
              <RefreshCw
                size={16}
                className={
                  refreshing
                    ? 'animate-spin'
                    : ''
                }
                aria-hidden="true"
              />

              <span className="hidden 2xl:inline">
                {refreshing ? 'Refreshing…' : 'Refresh'}
              </span>
            </button>
          )}

          <div className="hidden lg:block">
            <label
              htmlFor="zvpn-auto-refresh"
              className="sr-only"
            >
              Auto refresh interval
            </label>

            <select
              id="zvpn-auto-refresh"
              value={
                autoRefreshSeconds
                  === false
                  ? 0
                  : autoRefreshSeconds
              }
              onChange={
                handleIntervalChange
              }
              className="h-10 rounded-md border border-edge bg-raise px-3 font-mono text-xs font-medium text-dim outline-none transition hover:border-accent/50 focus:border-action"
              title={countdownText}
            >
              {supportedIntervals.map(
                (seconds) => (
                  <option
                    key={seconds}
                    value={seconds}
                  >
                    Auto: {seconds}s
                  </option>
                ),
              )}

              {canDisableAutoRefresh && (
                <option value={0}>
                  Auto: Off
                </option>
              )}
            </select>
          </div>

          <div className="hidden shrink-0 border-l border-edge pl-3 text-center 2xl:block">
            <p className="whitespace-nowrap font-mono text-sm font-medium text-ink">
              {displayName}
            </p>

            <p className="mt-0.5 font-mono text-[10px] uppercase tracking-[0.1em] text-mute">
              {primaryRole}
            </p>
          </div>

          <button
            type="button"
            disabled={logoutPending}
            onClick={onLogout}
            className="inline-flex h-10 items-center gap-2 rounded-md border border-edge bg-raise px-3.5 font-mono text-xs font-medium text-dim transition hover:border-danger/50 hover:text-danger disabled:cursor-not-allowed disabled:opacity-60"
          >
            <LogOut
              size={17}
              aria-hidden="true"
            />

            <span className="hidden sm:inline">
              {logoutPending
                ? 'Signing out...'
                : 'Sign out'}
            </span>
          </button>
        </div>
      </div>
    </header>
    <RefreshToast message={refreshError ?? refreshNotice} error={Boolean(refreshError)} />
    </>
  )
}

function getStatusStyle(
  state: LiveState,
) {
  if (state === 'live') {
    return {
      label: 'LIVE',
      container:
        'border-online/30 bg-online/10',
      dot:
        'vx-dot vx-dot-live bg-online text-online',
      text:
        'text-online',
    }
  }

  if (state === 'offline') {
    return {
      label: 'OFFLINE',
      container:
        'border-danger/30 bg-danger/10',
      dot:
        'vx-dot bg-danger text-danger',
      text:
        'text-danger',
    }
  }

  return {
    label: 'STALE',
    container:
      'border-warn/30 bg-warn/10',
    dot:
      'vx-dot bg-warn text-warn',
    text:
      'text-warn',
  }
}

function formatTime(
  date: Date,
  timezone: string,
  timezoneLabel: string,
) {
  const value =
    new Intl.DateTimeFormat(
      'en-IN',
      {
        timeZone: timezone,
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: true,
      },
    )
      .format(date)
      .replace(
        /\b(am|pm)\b/gi,
        (marker) =>
          marker.toUpperCase(),
      )

  return `${value} ${timezoneLabel}`
}
