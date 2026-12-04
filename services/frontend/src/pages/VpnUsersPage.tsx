import {
  useRef,
  useState,
} from 'react'
import {
  useQueryClient,
  useQuery,
} from '@tanstack/react-query'
import {
  RefreshCw,
  Search,
  UsersRound,
} from 'lucide-react'
import {
  ApiError,
} from '../api/http'
import {
  vpnUsersQueryKeys,
  type VpnUserListItem,
} from '../api/vpnUsers'
import {
  useCurrentUser,
} from '../auth/useCurrentUser'
import { configurationDownloadBlocker, downloadUserConfiguration } from '../api/configDownload'
import { getMailCapability, getMailJob, mailIsTerminal } from '../api/mailDelivery'
import { configurationRegenerationBlocker, regenerateAndMailConfiguration, regenerateUserConfiguration, getRegenerationJob } from '../api/configRegeneration'
import { CreateVpnUserControls } from './CreateVpnUserControls'
import { getUiCapabilities } from '../api/capabilities'
import { lifecycleBlocker, queueUserOperation, getUserOperation, type LifecycleAction } from '../api/userActions'
import { lastHandshakeValue, type ConnectionStatus } from './connectionStatus'
import { matchesStatusFilter, type StatusFilter } from './vpnUserFiltering'
import { useVpnUserRuntime } from '../hooks/useVpnUserRuntime'
import { ClientAccessNetworkCell } from './ClientAccessNetworkCell'
import { refreshVpnUsersPage } from './refreshVpnUsersPage'
import { UserPolicyEditor } from './UserPolicyEditor'
import { PublicEndpointCell, TrafficCell } from './UserLiveMetrics'
import { useAutoDismissNotice } from '../hooks/useAutoDismissNotice'
import { ResizableUserTable } from '../components/ResizableUserTable'
import { AccessExpiryCountdown } from '../components/AccessExpiryCountdown'
import { checkFrontendUpdate, manualRefreshResult } from '../utils/frontendUpdate'
import { getAppReloadBlocker } from '../utils/appReloadGuards'
import { useAppReloadGuard } from '../hooks/useAppReloadGuard'
import { RefreshToast } from '../components/RefreshToast'


const PAGE_SIZE = 50


export function VpnUsersPage() {
  const [listScrolled, setListScrolled] = useState(false)
  const queryClient = useQueryClient()
  const refreshLock = useRef(false)
  const [refreshing, setRefreshing] = useState(false)
  const [refreshNotice, setRefreshNotice] = useState<string | null>(null)
  const [refreshError, setRefreshError] = useState<string | null>(null)
  async function refreshPage() {
    if (refreshLock.current) return
    refreshLock.current = true
    setRefreshing(true)
    setRefreshNotice(null)
    setRefreshError(null)
    try {
      const [complete, update] = await Promise.all([refreshVpnUsersPage(queryClient), checkFrontendUpdate()])
      const result = manualRefreshResult(complete, update, getAppReloadBlocker())
      if (result.error) setRefreshError(result.message)
      else setRefreshNotice(result.message)
      if (result.reload) window.location.reload()
    } catch {
      setRefreshError('Unable to refresh user data. Try Refresh again.')
    } finally {
      refreshLock.current = false
      setRefreshing(false)
    }
  }
  const downloadLock = useRef(false)
  const [downloading, setDownloading] = useState(false)
  const mailLock = useRef(false)
  const mailIdentity = useRef<{ signature: string; key: string } | null>(null)
  const [mailBusy, setMailBusy] = useState(false)
  const [mailJobs, setMailJobs] = useState<string[]>([])
  const [mailNotice, setMailNotice] = useState<string | null>(null)
  const [mailError, setMailError] = useState<string | null>(null)
  const mailCapability = useQuery({ queryKey: ['mail-capability'], queryFn: getMailCapability })
  const [downloadNotice, setDownloadNotice] = useState<string | null>(null)
  const [downloadError, setDownloadError] = useState<string | null>(null)
  const regenerationLock = useRef(false)
  const [regenerating, setRegenerating] = useState(false)
  const [regenerationNotice, setRegenerationNotice] = useState<string | null>(null)
  const [regenerationError, setRegenerationError] = useState<string | null>(null)
  const lifecycleLock = useRef(false)
  const [lifecycleBusy,setLifecycleBusy] = useState(false)
  const [actionNotice,setActionNotice] = useState<string|null>(null)
  const [actionError,setActionError] = useState<string|null>(null)
  const [operationId,setOperationId] = useState<string|null>(null)
  const [policyUser,setPolicyUser] = useState<VpnUserListItem|null>(null)
  useAutoDismissNotice(actionNotice, setActionNotice, !lifecycleBusy && !actionError)
  useAutoDismissNotice(refreshNotice, setRefreshNotice, !refreshing && !refreshError)
  useAutoDismissNotice(downloadNotice, setDownloadNotice, !downloading && !downloadError)
  useAutoDismissNotice(regenerationNotice, setRegenerationNotice, !regenerating && !regenerationError)
  const capabilities = useQuery({queryKey:['capabilities'],queryFn:getUiCapabilities})
  const currentUser =
    useCurrentUser()

  const permissions =
    currentUser.data
      ?.user
      .permissions
      ?? []

  const canView =
    permissions.includes(
      'vpn_user.view',
    )

  const [
    searchInput,
    setSearchInput,
  ] = useState('')

  const [
    search,
    setSearch,
  ] = useState('')

  const [
    status,
    setStatus,
  ] =
    useState<
      StatusFilter
    >('')

  const [
    offset,
    setOffset,
  ] = useState(0)

  const [
    selectionIds,
    setSelectedIds,
  ] =
    useState<Set<string>>(
      new Set(),
    )

  const { query, observationNow, allUsers, connections } = useVpnUserRuntime(search, canView)
  const hideListHeader = Boolean(query.data) && listScrolled
  const filteredUsers = allUsers.filter(user => matchesStatusFilter(user, status, connections.get(user.id)!))
  const effectiveOffset = Math.min(offset, Math.max(0, Math.ceil(filteredUsers.length / PAGE_SIZE) - 1) * PAGE_SIZE)
  const items = filteredUsers.slice(effectiveOffset, effectiveOffset + PAGE_SIZE)
  const visibleIds = new Set(items.map(user => user.id))
  const selectedIds = new Set([...selectionIds].filter(id => visibleIds.has(id)))

  const selectedUsers = items.filter((item) => selectedIds.has(item.id))
  const operationBusy = downloading || regenerating || lifecycleBusy || mailBusy
  useAppReloadGuard(operationBusy, 'A user operation is in progress. Wait for it to finish, then click Refresh again.')
  const downloadBlocker = configurationDownloadBlocker(permissions, selectedUsers, selectedIds.size, operationBusy)
  const regenerationBlocker = configurationRegenerationBlocker(permissions, selectedUsers, selectedIds.size, operationBusy)
  const regenerateAndMailUser = selectedUsers[0]
  const regenerateAndMailBlocker = regenerationBlocker
    ?? (!permissions.includes('peer.download_config') ? 'Your account cannot send configurations.'
      : !mailCapability.data?.enabled ? 'Mail delivery is unavailable.'
      : !regenerateAndMailUser?.email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(regenerateAndMailUser.email)
        ? 'The selected user needs a valid registered email address.'
        : regenerateAndMailUser?.peer.credential_version == null ? 'The selected user has no current credential version.' : null)
  const actionReasons = Object.fromEntries((['enable','disable','delete'] as const).map(action => [action,lifecycleBlocker(action,permissions,selectedUsers,selectedIds.size,operationBusy,capabilities.data?.limits.max_bulk_users ?? 0)]))
  const policyReason = operationBusy ? 'A user operation is in progress.' : !permissions.includes('policy.view') ? 'Your account cannot view policies.' : selectedIds.size !== 1 || selectedUsers.length !== 1 ? 'Select exactly one user to edit user details and access policy.' : null

  function beginAction() {
    if (lifecycleLock.current || downloadLock.current || regenerationLock.current || mailLock.current) return false
    lifecycleLock.current = true; setLifecycleBusy(true); return true
  }
  function endAction() { lifecycleLock.current=false; setLifecycleBusy(false) }
  async function refreshActions() {
    clearSelection()
    await queryClient.invalidateQueries({queryKey:vpnUsersQueryKeys.all})
    await queryClient.invalidateQueries({queryKey:['dashboard']})
    await queryClient.invalidateQueries({queryKey:['policy']})
  }
  async function followOperation(id:string) {
    const deadline=Date.now()+120_000
    while(Date.now()<deadline) {
      const op=await getUserOperation(id)
      if(op.id!==id) throw new Error('Unexpected operation')
      setActionNotice(`User operation ${id}: ${op.status}, ${op.progress_percent}% complete.`)
      if(['completed','failed','partial_failed','cancelled'].includes(op.status)) {
        if(op.status!=='completed' || op.failed_items) setActionError(`Operation ${id} ended as ${op.status}. Inspect failed items before retrying; no new request was submitted.`)
        else setActionNotice(`User operation ${id} completed successfully.`)
        setOperationId(null); await refreshActions(); endAction(); return
      }
      await new Promise(resolve=>window.setTimeout(resolve,2000))
    }
    setActionError('The operation is still pending. Check its status below; do not submit it again.')
  }
  async function runLifecycle(action:LifecycleAction) {
    if(actionReasons[action] || lifecycleLock.current) return
    const users=[...selectedUsers]
    if(action==='delete' && !window.confirm(`Delete ${users.map(u=>u.username).join(', ')}? Credentials will be revoked, IPs released and runtime peers removed. Audit history is retained.`)) return
    if(!beginAction()) return
    setActionError(null); setActionNotice(`Queuing ${action}…`)
    let accepted=false
    try {
      const op=await queueUserOperation(action,users.map(u=>u.id)); accepted=true
      if(!op.id) throw new Error('Missing operation ID')
      setOperationId(op.id); await followOperation(op.id)
    } catch(error) {
      setActionError(error instanceof ApiError ? `${action} failed (HTTP ${error.status}): ${error.detail}` : 'Operation status is uncertain. Check the existing operation before trying again.')
      if(!accepted && error instanceof ApiError && [400,401,403,404,409,422].includes(error.status)) endAction()
    }
  }

  async function regenerateSelectedConfiguration() {
    if (lifecycleLock.current || regenerationLock.current || downloadLock.current || mailLock.current || regenerationBlocker) return
    const user = selectedUsers[0]
    if (!window.confirm(`Regenerate ${user.username}? Its current configuration will become invalid when keys rotate. Selected routes and access policy are preserved.`)) return
    regenerationLock.current = true
    setRegenerating(true)
    setRegenerationNotice(null)
    setRegenerationError(null)
    let terminal = false
    let jobId: string | null = null
    try {
      const queued = await regenerateUserConfiguration(user.username)
      jobId = queued.job_id
      if (!jobId || queued.peer_id !== user.peer.id) throw new Error('Unexpected regeneration response')
      setRegenerationNotice(`Regeneration queued for ${user.username}: job ${jobId}, credential version ${queued.target_credential_version}.`)
      const deadline = Date.now() + 90_000
      while (Date.now() < deadline) {
        const job = await getRegenerationJob(jobId)
        if (job.id !== jobId) throw new Error('Unexpected regeneration job')
        if (job.status === 'success' || job.status === 'failed') {
          terminal = true
          if (job.status === 'failed') {
            setRegenerationError(`Regeneration job ${jobId} failed. Inspect its status before requesting another rotation.`)
          } else {
            setRegenerationNotice(`Regeneration completed for ${user.username}: job ${jobId}, credential version ${queued.target_credential_version}. The previous configuration is superseded; download the new configuration once.`)
            clearSelection()
          }
          break
        }
        await new Promise((resolve) => window.setTimeout(resolve, 2_000))
      }
      if (!terminal) setRegenerationError(`Regeneration job ${jobId} is still pending after 90 seconds. Further configuration actions are blocked here until its state is checked; do not submit again.`)
    } catch (error) {
      if (!jobId && error instanceof ApiError && [401, 403, 404, 409].includes(error.status)) terminal = true
      setRegenerationError(error instanceof ApiError
        ? `Regeneration request/status failed (HTTP ${error.status}): ${error.detail}`
        : 'Regeneration status is uncertain. Check the existing job before requesting another rotation.')
    } finally {
      try {
        await queryClient.invalidateQueries({ queryKey: vpnUsersQueryKeys.all })
        await queryClient.invalidateQueries({ queryKey: ['dashboard'] })
        await queryClient.invalidateQueries({ queryKey: ['policy'] })
      } finally {
        if (terminal) {
          regenerationLock.current = false
          setRegenerating(false)
        }
      }
    }
  }

  async function downloadSelectedConfiguration() {
    if (lifecycleLock.current || downloadLock.current || regenerationLock.current || mailLock.current || downloadBlocker) return
    const user = selectedUsers[0]
    downloadLock.current = true
    setDownloading(true)
    setDownloadNotice(null)
    setDownloadError(null)
    try {
      const { blob, filename } = await downloadUserConfiguration(user.username)
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = filename
      document.body.appendChild(link)
      try {
        link.click()
      } finally {
        link.remove()
        window.setTimeout(() => URL.revokeObjectURL(url), 60_000)
      }
      setDownloadNotice(`Configuration download started for ${user.username}. This configuration can only be delivered once.`)
      clearSelection()
    } catch (error) {
      if (error instanceof ApiError) {
        setDownloadError(error.status === 410
          ? `Configuration unavailable: ${error.detail}`
          : error.status === 403
            ? 'Configuration download denied. Your permission or security token may have changed; refresh and sign in again if necessary.'
            : error.status === 401
              ? 'Your session has expired. Sign in again before downloading.'
              : `Configuration download failed (HTTP ${error.status}).`)
      } else {
        setDownloadError('The configuration could not be saved. Refresh delivery status before retrying; a one-time response may already have been consumed.')
      }
    } finally {
      try {
        await queryClient.invalidateQueries({ queryKey: vpnUsersQueryKeys.all })
        await queryClient.invalidateQueries({ queryKey: ['dashboard'] })
      } finally {
        downloadLock.current = false
        setDownloading(false)
      }
    }
  }

  const total = filteredUsers.length
  const pagination = { total, has_more: effectiveOffset + PAGE_SIZE < total }

  const pageStart =
    total === 0
      ? 0
      : effectiveOffset + 1

  const pageEnd =
    effectiveOffset + items.length

  const allVisibleSelected =
    items.length > 0
    && items.every(
      (item) =>
        selectedIds.has(
          item.id,
        ),
    )

  function clearSelection() {
    setSelectedIds(
      new Set(),
    )
  }

  async function followMail(ids: string[]) {
    const deadline = Date.now() + 120_000
    while (Date.now() < deadline) {
      const jobs = await Promise.all(ids.map(getMailJob))
      if (jobs.some((job, index) => job.id !== ids[index])) throw new Error('Unexpected mail job response')
      const accepted = jobs.filter(job => job.status === 'accepted')
      const failed = jobs.filter(job => job.status === 'failed' || job.status === 'needs_review' || job.status === 'cancelled')
      setMailNotice(`${accepted.length} of ${jobs.length} emails accepted by Microsoft${failed.length ? `; ${failed.length} need attention` : ''}.`)
      if (jobs.every(mailIsTerminal)) {
        setMailError(failed.length ? failed.map(job => `${job.recipient}: ${job.detail}`).join(' ') : null)
        setMailJobs([])
        setMailBusy(false)
        mailLock.current = false
        mailIdentity.current = null
        await queryClient.invalidateQueries({ queryKey: vpnUsersQueryKeys.all })
        clearSelection()
        return
      }
      await new Promise(resolve => window.setTimeout(resolve, 2_000))
    }
    setMailError('Mail is still queued or sending. Check status below; do not send another request.')
  }

  async function regenerateAndSendSelectedConfiguration() {
    if (regenerateAndMailBlocker || mailLock.current || lifecycleLock.current || downloadLock.current || regenerationLock.current) return
    const user = selectedUsers[0]
    const recipient = user?.email
    const version = user?.peer.credential_version
    if (!recipient || version == null) return
    if (!window.confirm(`Regenerate the VPN configuration for ${user.username} and send the new CONF and installation guide to ${recipient}?\n\nThe old CONF will stop working as soon as the keys rotate. The user will need to import the new CONF to reconnect.`)) return
    const signature = JSON.stringify([user.id, recipient, version])
    if (mailIdentity.current?.signature !== signature) mailIdentity.current = { signature, key: crypto.randomUUID() }
    mailLock.current = true
    setMailBusy(true)
    setMailError(null)
    setMailNotice('Queuing configuration regeneration and email delivery…')
    try {
      const result = await regenerateAndMailConfiguration(user.username, recipient, version, mailIdentity.current.key)
      if (!result.job_id || !result.mail_job_id) throw new Error('Unexpected regeneration and mail response')
      const jobs = [result.mail_job_id]
      setMailJobs(jobs)
      await followMail(jobs)
    } catch (failure) {
      setMailError(failure instanceof ApiError ? `Mail request failed: ${failure.detail}` : 'Mail status is uncertain. Check the existing delivery before sending again.')
      if (failure instanceof ApiError && [401, 403, 404, 409, 422, 503].includes(failure.status)) {
        mailLock.current = false
        setMailBusy(false)
      }
    }
  }

  function applySearch(
    event:
      React.FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault()

    setSearch(
      searchInput.trim(),
    )

    setOffset(0)
    clearSelection()
  }

  function changeStatus(
    value:
      StatusFilter,
  ) {
    setStatus(value)
    setOffset(0)
    clearSelection()
  }

  function toggleUser(
    userId: string,
  ) {
    setSelectedIds(
      (current) => {
        const next =
          new Set(current)

        if (
          next.has(userId)
        ) {
          next.delete(
            userId,
          )
        } else {
          next.add(
            userId,
          )
        }

        return next
      },
    )
  }

  function toggleVisibleUsers() {
    setSelectedIds(
      (current) => {
        const next =
          new Set(current)

        if (
          allVisibleSelected
        ) {
          for (
            const item
            of items
          ) {
            next.delete(
              item.id,
            )
          }
        } else {
          for (
            const item
            of items
          ) {
            next.add(
              item.id,
            )
          }
        }

        return next
      },
    )
  }

  function previousPage() {
    setOffset(
      Math.max(
        0,
        effectiveOffset - PAGE_SIZE,
      ),
    )

    clearSelection()
  }

  function nextPage() {
    setOffset(
      effectiveOffset + PAGE_SIZE,
    )

    clearSelection()
  }

  if (!canView) {
    return (
      <section className="rounded-lg border border-warn/30 bg-warn/10 p-7">
        <h1 className="font-mono text-xl font-bold uppercase tracking-[0.03em] text-ink">
          VPN USERS
        </h1>

        <p className="mt-2 text-sm leading-6 text-warn">
          Your account does not have the
          vpn_user.view permission required
          to access VPN user management.
        </p>
      </section>
    )
  }

  return (
    <div className="space-y-6">
      <header className={hideListHeader ? 'hidden' : 'flex flex-col gap-4 xl:flex-row xl:items-end xl:justify-between'}>
        <div>
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-md border border-accent/30 bg-accent/10 text-accent">
              <UsersRound
                size={22}
                aria-hidden="true"
              />
            </div>

            <div>
              <h1 className="font-mono text-2xl font-bold uppercase tracking-[0.03em] text-ink">
                VPN USERS
              </h1>

              <p className="mt-1 text-sm text-mute">
                Management of ZeroHack VPN Users
              </p>
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={() => void refreshPage()}
          disabled={refreshing}
          aria-busy={refreshing}
          title="Reload users, runtime status and client access networks."
          className="inline-flex h-10 items-center justify-center gap-2 self-start rounded-md border border-edge bg-raise px-4 text-sm font-medium text-dim transition hover:bg-raise disabled:cursor-not-allowed disabled:opacity-60 xl:self-auto"
        >
          <RefreshCw
            size={16}
            className={
              refreshing
                ? 'animate-spin motion-reduce:animate-none'
                : ''
            }
            aria-hidden="true"
          />

          {refreshing ? 'Refreshing…' : 'Refresh'}
        </button>
      </header>
      <RefreshToast message={refreshNotice} />
      {refreshError && <p role="alert" className="rounded-lg border border-danger/30 bg-danger/10 px-4 py-3 text-sm text-danger">{refreshError}</p>}

      <CreateVpnUserControls permissions={permissions} hideTrigger={hideListHeader} onCreated={(username) => {
        setSearchInput(username)
        setSearch(username)
        setStatus('')
        setOffset(0)
        clearSelection()
      }} />

      <section className="rounded-lg border border-edge bg-raise vx-surface">
        <div className="border-b border-edge p-5">
          <div className="flex flex-col gap-4 xl:flex-row xl:items-center xl:justify-between">
            <form
              onSubmit={applySearch}
              className="flex w-full max-w-xl gap-2"
            >
              <div className="relative flex-1">
                <Search
                  size={17}
                  className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-mute"
                  aria-hidden="true"
                />

                <input
                  type="search"
                  value={
                    searchInput
                  }
                  onChange={(
                    event,
                  ) =>
                    setSearchInput(
                      event.target.value,
                    )
                  }
                  placeholder="Search - Username, Actual Name, VPN IP, Email, Remarks/Tags"
                  className="h-10 w-full rounded-md border border-edge bg-base pl-10 pr-3 text-sm text-ink outline-none transition placeholder:text-mute focus:border-action focus:ring-4 focus:ring-action/20"
                />
              </div>

              <button
                type="submit"
                className="h-10 rounded-md bg-action px-4 text-sm font-medium text-white transition hover:bg-action-hi"
              >
                Search
              </button>
            </form>

            <div className="flex items-center gap-3">
              <label
                htmlFor="vpn-user-status"
                className="text-sm font-medium text-dim"
              >
                Status Filter
              </label>

              <select
                id="vpn-user-status"
                value={status}
                onChange={(
                  event,
                ) => {
                  const value =
                    event.target.value

                  if (
                    value === 'active'
                    || value === 'disabled'
                    || value === 'disconnected'
                  ) {
                    changeStatus(
                      value,
                    )
                  } else {
                    changeStatus('')
                  }
                }}
                className="h-10 rounded-md border border-edge bg-base px-3 text-sm text-dim outline-none focus:border-action focus:ring-4 focus:ring-action/20"
              >
                <option value="">
                  All Users
                </option>

                <option value="active">
                  Active
                </option>

                <option value="disconnected">Disconnected</option>

                <option value="disabled">
                  Disabled
                </option>
              </select>
            </div>
          </div>

          {(search || status) && (
            <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-mute">
              <span>
                Filters:
              </span>

              {search && (
                <span className="rounded-lg bg-raise px-2.5 py-1 font-medium text-dim">
                  Search: {search}
                </span>
              )}

              {status && (
                <span className="rounded-lg bg-raise px-2.5 py-1 font-medium capitalize text-dim">
                  Status: {status}
                </span>
              )}

              <button
                type="button"
                onClick={() => {
                  setSearchInput('')
                  setSearch('')
                  setStatus('')
                  setOffset(0)
                  clearSelection()
                }}
                className="font-medium text-accent hover:text-accent"
              >
                Clear filters
              </button>
            </div>
          )}
        </div>

        <div className="flex flex-col gap-3 border-b border-edge bg-raise/70 px-5 py-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="text-sm text-dim">
            <span className="font-semibold text-ink">
              {selectedIds.size}
            </span>
            {' '}
            selected
          </div>

          <div className="flex flex-wrap gap-2">
            <button type="button" disabled={regenerateAndMailBlocker !== null}
              title={regenerateAndMailBlocker ?? 'Rotate the VPN keys and email the replacement to the registered address.'}
              onClick={() => void regenerateAndSendSelectedConfiguration()} aria-busy={mailBusy}
              className="min-h-9 self-start rounded-lg border border-warn/40 bg-raise px-3 py-1.5 text-sm text-warn disabled:cursor-not-allowed disabled:opacity-45">
              Regenerate &amp; Send New Configuration and VPN Installation Document on Mail
            </button>
            {(['enable','disable'] as const).map(action => <button key={action} type="button" disabled={actionReasons[action]!==null} title={actionReasons[action] ?? `${action} selected users through the provisioning workflow.`} onClick={()=>void runLifecycle(action)} className="h-9 rounded-md border border-edge bg-raise text-dim transition hover:border-accent/50 hover:text-accent px-3 text-sm capitalize disabled:cursor-not-allowed disabled:opacity-45">{action==='enable'?'Enable':'Disable'}</button>)}

            <button
              type="button"
              disabled={downloadBlocker !== null}
              title={downloadBlocker ?? 'Download the selected user configuration once.'}
              onClick={() => void downloadSelectedConfiguration()}
              aria-busy={downloading}
              className="h-9 rounded-lg border border-action/40 bg-raise px-3 text-sm font-medium text-accent disabled:cursor-not-allowed disabled:opacity-45"
            >
              {downloading ? 'Downloading configuration…' : 'Download Configuration'}
            </button>

            <button
              type="button"
              disabled={regenerationBlocker !== null}
              title={regenerationBlocker ?? 'Rotate the selected user keys; the previous configuration will be superseded.'}
              onClick={() => void regenerateSelectedConfiguration()}
              aria-busy={regenerating}
              className="h-9 rounded-lg border border-warn/40 bg-raise px-3 text-sm font-medium text-warn disabled:cursor-not-allowed disabled:opacity-45"
            >
              {regenerating ? 'Regenerating configuration…' : 'Regenerate Configuration'}
            </button>

            <button type="button" disabled={actionReasons.delete!==null} title={actionReasons.delete ?? 'Delete selected users with confirmation and asynchronous cleanup.'} onClick={()=>void runLifecycle('delete')} className="h-9 rounded-lg border border-danger/30 px-3 text-sm text-danger disabled:cursor-not-allowed disabled:opacity-45">Delete</button>
            <button type="button" disabled={policyReason!==null} title={policyReason ?? 'View and edit this user details and access policy.'} onClick={()=>setPolicyUser(selectedUsers[0])} className="h-9 rounded-md border border-edge bg-raise text-dim transition hover:border-accent/50 hover:text-accent px-3 text-sm disabled:opacity-45">Edit User Configuration and Access Policy</button>
          </div>
        </div>

        {selectedIds.size === 1 && downloadBlocker && !operationBusy && <p role="status" className="mx-5 my-3 text-sm text-dim">Download Configuration: {downloadBlocker}</p>}
        {downloadNotice && <p role="status" className="m-5 text-sm text-online">{downloadNotice}</p>}
        {mailNotice && <p role="status" className="m-5 text-sm text-accent">{mailNotice}</p>}
        {mailError && <p role="alert" className="m-5 text-sm text-danger">{mailError}</p>}
        {mailJobs.length > 0 && <button type="button" onClick={() => { setMailError(null); void followMail(mailJobs).catch(() => setMailError('Unable to read mail status. No new delivery was submitted.')) }} className="m-5 rounded-md border border-edge px-3 py-2 text-sm">Check mail delivery status</button>}
        {downloadError && <p role="alert" className="m-5 text-sm text-danger">{downloadError}</p>}
        {regenerationNotice && <p role="status" className="m-5 text-sm text-online">{regenerationNotice}</p>}
        {regenerationError && <p role="alert" className="m-5 text-sm text-danger">{regenerationError}</p>}
        {actionNotice && <p role="status" className="m-5 text-sm text-accent">{actionNotice}</p>}
        {actionError && <p role="alert" className="m-5 text-sm text-danger">{actionError}</p>}
        {operationId && <button type="button" onClick={()=>void followOperation(operationId).catch(()=>setActionError('Unable to read operation status. No new request was sent.'))} className="m-5 rounded-md border border-edge bg-raise text-dim transition hover:border-accent/50 hover:text-accent px-3 py-2 text-sm">Check operation status</button>}
        {policyUser && <UserPolicyEditor key={policyUser.id} user={policyUser} permissions={permissions} busy={operationBusy} begin={beginAction} end={endAction} onSaved={()=>{setActionNotice('Access Policy Updated Successfully. If client routes or the VPN connection changed, regenerate and download a new configuration to update the client.');void queryClient.invalidateQueries({queryKey:vpnUsersQueryKeys.all});void queryClient.invalidateQueries({queryKey:['dashboard']})}} onClose={()=>setPolicyUser(null)} />}
          {query.isPending && (
          <div className="flex min-h-64 items-center justify-center p-8 text-sm text-mute">
            Loading VPN users...
          </div>
        )}

        {query.isError && (
          <div
            role="alert"
            className="m-5 rounded-md border border-danger/30 bg-danger/10 px-4 py-4 text-sm text-danger"
          >
            {query.error instanceof ApiError
              ? query.error.detail
              : 'Unable to load VPN users.'}
          </div>
        )}

        {query.data && (
          <>
            <ResizableUserTable compact={hideListHeader} onScrollStateChange={setListScrolled} selectAll={
              <input type="checkbox" checked={allVisibleSelected} onChange={toggleVisibleUsers}
                disabled={items.length === 0} aria-label="Select all visible VPN users"
                className="h-4 w-4 rounded border-edge" />
            }>
                <tbody>
                  {items.length === 0 ? (
                    <tr>
                      <td
                        colSpan={10}
                        className="px-6 py-16 text-center"
                      >
                        <p className="text-sm font-medium text-dim">
                          No VPN users found
                        </p>

                        <p className="mt-1 text-xs text-mute">
                          Adjust the current search or status filter.
                        </p>
                      </td>
                    </tr>
                  ) : (
                    items.map(
                      (item) => (
                        <VpnUserRow
                          key={item.id}
                          item={item}
                          canViewPolicy={permissions.includes('policy.view')}
                          observationNow={observationNow}
                          connection={connections.get(item.id)!}
                          telemetryFailed={query.isError}
                          selected={
                            selectedIds.has(
                              item.id,
                            )
                          }
                          onToggle={() =>
                            toggleUser(
                              item.id,
                            )
                          }
                        />
                      ),
                    )
                  )}
                </tbody>
            </ResizableUserTable>

            <footer className="flex flex-col gap-3 border-t border-edge px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-sm text-mute">
                Showing{' '}
                <span className="font-medium text-dim">
                  {pageStart}
                </span>
                {' - '}
                <span className="font-medium text-dim">
                  {pageEnd}
                </span>
                {' of '}
                <span className="font-medium text-dim">
                  {total}
                </span>
                {' users'}
              </p>

              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={
                    previousPage
                  }
                  disabled={
                    effectiveOffset === 0
                    || query.isFetching
                  }
                  className="h-9 rounded-lg border border-edge bg-raise px-3 text-sm font-medium text-dim transition hover:bg-raise disabled:cursor-not-allowed disabled:opacity-50"
                >
                  Previous
                </button>

                <button
                  type="button"
                  onClick={
                    nextPage
                  }
                  disabled={
                    !pagination
                      ?.has_more
                    || query.isFetching
                  }
                  className="h-9 rounded-lg border border-edge bg-raise px-3 text-sm font-medium text-dim transition hover:bg-raise disabled:cursor-not-allowed disabled:opacity-50"
                >
                  Next
                </button>
              </div>
            </footer>
          </>
        )}
      </section>
    </div>
  )
}


function VpnUserRow({
  item,
  canViewPolicy,
  observationNow,
  telemetryFailed,
  connection,
  selected,
  onToggle,
}: {
  item: VpnUserListItem
  canViewPolicy: boolean
  observationNow: number
  telemetryFailed: boolean
  connection: ConnectionStatus
  selected: boolean
  onToggle: () => void
}) {
  const handshake = lastHandshakeValue(item.runtime, observationNow, telemetryFailed)
  const lastSeen = handshake === 'Unknown' || handshake === 'No Handshake' ? handshake : formatIst(handshake)
  const accountStatus = item.status === 'disabled' ? 'Disabled' : connection

  return (
    <tr className="border-b border-edge text-sm transition hover:bg-raise/70 last:border-b-0">
      <td className="px-5 py-4">
        <input
          type="checkbox"
          checked={selected}
          onChange={onToggle}
          aria-label={
            `Select ${item.username}`
          }
          className="h-4 w-4 rounded border-edge"
        />
      </td>

      <td className="px-4 py-4">
        <div className="font-semibold text-ink">
          {item.username}
        </div>
      </td>

      <td className="px-4 py-4 text-dim">
        {item.display_name || '—'}
      </td>

      <td className="px-4 py-4 text-dim">
        {normaliseEmail(
          item.email,
        )}
      </td>

      <td className="px-4 py-4">
        <span className="font-mono text-[13px] font-medium text-ink">
          {item.ip.address ?? '—'}
        </span>
      </td>

      <td className="px-4 py-4 text-dim">
        <ClientAccessNetworkCell username={item.username} peerId={item.peer.id} canViewPolicy={canViewPolicy} />
      </td>

      <td className="px-4 py-4 align-top">
        <PublicEndpointCell user={item} active={connection === 'Active'} failed={telemetryFailed} now={observationNow} />
      </td>

      <td className="px-4 py-4">
        <span title={item.status === 'disabled' ? 'VPN access is disabled. Use Enable to restore access manually.' : 'Inferred from fresh runtime telemetry and recent handshake or received traffic; idle peers without keepalive may appear disconnected.'}
          className={['inline-flex items-center gap-2 whitespace-nowrap rounded-full border px-3 py-1.5 text-xs font-semibold',
            connection === 'Active' ? 'border-online/30 bg-online/10 text-online'
            : connection === 'Disconnected' ? 'border-danger/30 bg-danger/10 text-danger'
            : 'border-edge bg-raise text-dim'].join(' ')}>
          <span aria-hidden="true" className={['h-2 w-2 shrink-0 rounded-full',
            connection === 'Active' ? 'vx-dot vx-dot-live bg-online text-online'
            : connection === 'Disconnected' ? 'vx-dot bg-danger text-danger'
            : 'bg-mute'].join(' ')} />
          {accountStatus}
        </span>
        <AccessExpiryCountdown user={item} serverNow={observationNow} />
      </td>

      <td className="px-4 py-4">
        <TrafficCell user={item} now={observationNow} failed={telemetryFailed} />
      </td>

      <td className="px-4 py-4 text-sm text-dim">
        {lastSeen}
      </td>
    </tr>
  )
}


function formatIst(
  value: string,
) {
  const date =
    new Date(value)

  if (
    Number.isNaN(
      date.getTime(),
    )
  ) {
    return value
  }

  return (
    new Intl.DateTimeFormat(
      'en-IN',
      {
        timeZone:
          'Asia/Kolkata',

        day:
          '2-digit',

        month:
          'short',

        year:
          'numeric',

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
        /\bam\b/gi,
        'AM',
      )
      .replace(
        /\bpm\b/gi,
        'PM',
      )
    + ' IST'
  )
}


function normaliseEmail(
  value: string | null,
) {
  if (
    !value
    || value.trim() === ''
    || value.trim()
      .toUpperCase() === 'NA'
  ) {
    return '—'
  }

  return value
}
