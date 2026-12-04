import { useEffect, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError } from '../api/http'
import { vpnUsersQueryKeys } from '../api/vpnUsers'
import { getMailCapability, getMailJob, mailIsTerminal } from '../api/mailDelivery'
import { buildCreateUserPayload, createVpnUser, creationRequestIdentity, getCreationJob, getNextAvailableVpnIp, type CreatedUser, type CreateUserFields } from '../api/vpnUserCreate'

import { AccessExpiryPicker } from '../components/AccessExpiryPicker'
import { AfterHoursAlertCheckbox } from '../components/AfterHoursAlertCheckbox'
import { VpnConnectionPicker } from '../components/VpnConnectionPicker'
import { expiryDraft, expiryValue } from '../api/accessExpiry'

import { useAppReloadGuard } from '../hooks/useAppReloadGuard'

const policyNames = { split: 'Split Tunnel', restricted_full: 'Restricted Full Tunnel', full: 'Full Tunnel' }
const initial: CreateUserFields = { username: '', ip_address: '', actual_username: '', email_id: '', remark: '', policy_name: policyNames.split, tunnel_mode: 'split', client_routes: '' }
const tunnelPolicyLabels = {
  split: 'Split Tunnel (Only Selected Destinations)',
  restricted_full: 'Restricted Full Tunnel (Only Explicitly Allowed Destinations; Everything Else DROP)',
  full: 'Full Tunnel (Internet and Internal Resources through VPN Server)',
}
const clientNetworkPlaceholders = {
  split: 'For example, 10.50.0.0/24',
  restricted_full: 'For this Tunnel Policy kindly Manually Provide the Allowed Destination Address/URL',
  full: 'For Example - 0.0.0.0/0',
}

export function CreateVpnUserForm({ permissions, onCreated, onClose }: { permissions: readonly string[]; onCreated: (username: string) => void; onClose?: () => void }) {
  const queryClient = useQueryClient()
  const nextIp = useQuery({
    queryKey: [...vpnUsersQueryKeys.all, 'next-available-ip'],
    queryFn: getNextAvailableVpnIp,
    enabled: permissions.includes('vpn_user.bulk_create'),
    staleTime: 0,
    refetchInterval: 15_000,
    retry: 1,
  })
  const splitNetworks = nextIp.data?.default_allowed_ips?.join(', ') ?? ''

  const [fields, setFields] = useState<CreateUserFields>(initial)
  const initializedRoutes = useRef(false)
  useEffect(() => {
    if (!splitNetworks || initializedRoutes.current) return
    initializedRoutes.current = true
    setFields(current => current.tunnel_mode === 'split' && !current.client_routes
      ? { ...current, client_routes: splitNetworks } : current)
  }, [splitNetworks])
  const [busy, setBusy] = useState(false)
  const [locked, setLocked] = useState(false)
  const [done, setDone] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [accepted, setAccepted] = useState<CreatedUser | null>(null)
  const [pending, setPending] = useState(false)
  const pendingRequest = useRef(false)
  const submitLock = useRef(false)
  const inFlight = useRef(false)
  const identity = useRef<{ signature: string; key: string } | null>(null)
  const [sendEmail, setSendEmail] = useState(false)
  const [accessExpiry, setAccessExpiry] = useState(() => expiryDraft())
  const [afterHoursAlerts, setAfterHoursAlerts] = useState(false)
  const mailCapability = useQuery({ queryKey: ['mail-capability'], queryFn: getMailCapability })
  const mailStatus = useQuery({
    queryKey: ['mail-job', accepted?.mail_job_id], queryFn: () => getMailJob(accepted!.mail_job_id!),
    enabled: Boolean(accepted?.mail_job_id),
    refetchInterval: query => query.state.data && mailIsTerminal(query.state.data) ? false : 2_000,
  })
  useAppReloadGuard(busy || pending || (!done && (JSON.stringify(fields) !== JSON.stringify({...initial, client_routes: splitNetworks}) || sendEmail || accessExpiry.enabled || afterHoursAlerts)),
    busy || pending ? 'User creation is pending. Wait for its result, then click Refresh again.' : 'Your new-user form has unsaved changes. Save or close it, then click Refresh again.')
  function updatePending(value: boolean) { pendingRequest.current = value; setPending(value) }
  function closeForm() { if (!inFlight.current && !pendingRequest.current) onClose?.() }

  async function followJob(created: CreatedUser) {
    const deadline = Date.now() + 90_000
    while (Date.now() < deadline) {
      const job = await getCreationJob(created.job_id)
      if (job.id !== created.job_id || job.resource_id !== created.vpn_user_id) throw new Error('Unexpected provisioning response')
      if (job.status === 'success') {
        updatePending(false)
        setDone(true)
        setNotice(`User ${created.username} created at ${created.vpn_ip}. Provisioning succeeded (job ${created.job_id}).`)
        setError(null)
        onCreated(created.username)
        await queryClient.invalidateQueries({ queryKey: vpnUsersQueryKeys.all })
        await queryClient.invalidateQueries({ queryKey: ['dashboard'] })
        return
      }
      if (job.status === 'failed' || job.status === 'cancelled') {
        updatePending(false)
        setError(`Provisioning ${job.status} for ${created.username} (job ${created.job_id}). The user may already exist; inspect it before creating another request.`)
        await queryClient.invalidateQueries({ queryKey: vpnUsersQueryKeys.all })
        return
      }
      setNotice(`Provisioning ${created.username}: ${job.status} (job ${created.job_id}).`)
      await new Promise(resolve => window.setTimeout(resolve, 2_000))
    }
    setError('Provisioning is still pending. Check provisioning status below; do not submit another creation request.')
  }

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (submitLock.current || !permissions.includes('vpn_user.bulk_create')) return
    setError(null)
    if (sendEmail && (!mailCapability.data?.enabled || !permissions.includes('peer.download_config'))) {
      setError('Mail delivery is unavailable or your account cannot deliver VPN configurations.')
      return
    }
    if (sendEmail && !fields.email_id.trim()) {
      setError('Enter the user email address to send the configuration and installation guide.')
      return
    }
    let payload
    try { payload = { ...buildCreateUserPayload(fields), expires_at: expiryValue(accessExpiry), access_expiry_quarterly:Boolean(accessExpiry.enabled && accessExpiry.quarterly), ...(sendEmail ? { send_email: true } : {}), ...(afterHoursAlerts ? { after_hours_alerts: true } : {}) } } catch (validation) {
      setError(validation instanceof Error ? validation.message : 'Check the form values.')
      return
    }
    submitLock.current = true
    updatePending(true)
    inFlight.current = true
    setBusy(true)
    setLocked(true)
    setNotice('Submitting user creation…')
    identity.current = creationRequestIdentity(identity.current, payload, () => crypto.randomUUID())
    let queued = false
    try {
      const created = await createVpnUser(payload, identity.current.key)
      queued = true
      if (!created.job_id || !created.vpn_user_id || created.username !== payload.username || created.vpn_ip !== payload.ip_address) throw new Error('Unexpected creation response')
      setAccepted(created)
      await followJob(created)
    } catch (failure) {
      if (!queued && failure instanceof ApiError && [401, 403, 409, 422].includes(failure.status)) {
        updatePending(false)
        submitLock.current = false
        setLocked(false)
        setNotice(null)
        setError(`User creation failed (HTTP ${failure.status}): ${failure.detail}`)
      } else {
        setError(queued ? 'Creation was accepted, but provisioning status could not be read. Check the existing job below; do not create again.' : 'The request result is uncertain. Check VPN Users before submitting again; no automatic retry was sent.')
      }
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  async function checkStatus() {
    if (!accepted || inFlight.current) return
    inFlight.current = true
    setBusy(true)
    setError(null)
    try { await followJob(accepted) } catch { setError('Unable to read provisioning status. Your creation request was not resubmitted.') }
    finally { inFlight.current = false; setBusy(false) }
  }

  if (!permissions.includes('vpn_user.bulk_create')) return null
  const inputClass = 'mt-1 w-full rounded-md border border-edge bg-base px-3 py-2 text-sm text-ink outline-none transition focus:border-action disabled:bg-raise disabled:text-mute'
  const change = (name: keyof CreateUserFields, value: string) => setFields(current => {
    if (name === 'tunnel_mode') {
      const mode = value as CreateUserFields['tunnel_mode']
      return { ...current, tunnel_mode: mode, policy_name: policyNames[mode], client_routes: mode === 'split' ? splitNetworks : mode === 'full' ? '0.0.0.0/0' : '' }
    }
    return { ...current, [name]: value }
  })

  return <section className="rounded-lg border border-edge bg-panel p-5 vx-surface">
    <h2 className="font-mono text-base font-bold uppercase tracking-[0.03em] text-ink">Create VPN User</h2>
    <form onSubmit={event => void submit(event)} noValidate className="mt-4 space-y-4">
      <fieldset disabled={locked} className="grid gap-4 md:grid-cols-2">
        <label className="text-sm font-medium">Username<span className="text-danger">*</span><input className={inputClass} value={fields.username} onChange={e => change('username', e.target.value)} maxLength={64} autoComplete="off" required /></label>
        <div className="min-w-0">
          <label className="text-sm font-medium">VPN IP Address<span className="text-danger">*</span><input className={inputClass} value={fields.ip_address} onChange={e => change('ip_address', e.target.value)} placeholder="Enter a VPN IP, or use the available address below" autoComplete="off" aria-describedby="create-user-next-ip" required /></label>
          <p id="create-user-next-ip" role="status" className="mt-2 text-xs text-accent">
            {nextIp.isError ? 'Unable to check the next available IP.' : nextIp.isPending ? 'Checking next available IP…' : nextIp.data.status === 'available' ? <>Next Available IP – <strong className="font-mono">{nextIp.data.next_available_ip}</strong></> : nextIp.data.status === 'exhausted' ? 'No available IP addresses in the VPN pool.' : 'No enabled VPN IP pool is configured.'}
          </p>
        </div>
        <div className="min-w-0 space-y-3">
          <label className="block text-sm font-medium">Actual Name (<span className="text-warn">Optional</span>)<input className={inputClass} value={fields.actual_username} onChange={e => change('actual_username', e.target.value)} maxLength={128} /></label>
          <AccessExpiryPicker value={accessExpiry} onChange={setAccessExpiry} disabled={locked} embedded />
          {mailCapability.data?.enabled && <AfterHoursAlertCheckbox checked={afterHoursAlerts} onChange={setAfterHoursAlerts} disabled={locked} />}
        </div>
        <div className="min-w-0">
          <label className="text-sm font-medium">Email (<span className="text-warn">Optional</span>)<input className={inputClass} type="email" value={fields.email_id} onChange={e => change('email_id', e.target.value)} maxLength={254} /></label>
          {mailCapability.data?.enabled && <fieldset className="mt-3" aria-describedby="create-user-mail-help">
            <legend className="text-sm">Do you want to send the CONF File &amp; VPN Installation Document on User Mail</legend>
            <div className="mt-2 flex gap-5 text-sm">
              <label className="inline-flex items-center gap-2"><input type="checkbox" aria-label="Yes, send files on user mail" checked={sendEmail} onChange={e => { setSendEmail(e.target.checked); setError(null) }} className="h-4 w-4 accent-online" />Yes</label>
              <label className="inline-flex items-center gap-2"><input type="checkbox" aria-label="No, do not send files on user mail" checked={!sendEmail} onChange={() => { setSendEmail(false); setError(null) }} className="h-4 w-4 accent-online" />No</label>
            </div>
            <p id="create-user-mail-help" className="mt-2 text-xs text-mute">Yes sends this user’s configuration and setup guide after provisioning.</p>
          </fieldset>}
        </div>
        {nextIp.data?.failover_endpoint ? <VpnConnectionPicker value={fields.vpn_connection ?? 'airtel'}
          endpoint={fields.vpn_connection === 'failover' ? nextIp.data.failover_endpoint : nextIp.data.direct_endpoint}
          onChange={value => setFields(current => ({ ...current, vpn_connection: value === 'failover' ? value : undefined }))} /> :
          nextIp.data?.direct_endpoint && <p className="text-sm text-dim md:col-span-2">VPN endpoint <code>{nextIp.data.direct_endpoint}</code></p>}
        <label className="text-sm font-medium">Tunnel Policy Name (<span className="text-warn">Optional</span>)<input className={inputClass} value={fields.policy_name} onChange={e => change('policy_name', e.target.value)} placeholder="For Example - Split Tunnel, Restricted Full Tunnel, Full Tunnel" maxLength={128} /></label>
        <div className="min-w-0">
          <label className="text-sm font-medium">Tunnel Policy<span className="text-danger">*</span><select className={inputClass} value={fields.tunnel_mode} onChange={e => change('tunnel_mode', e.target.value)} required>
            <option value="split">{tunnelPolicyLabels.split}</option>
            <option value="restricted_full">{tunnelPolicyLabels.restricted_full}</option>
            <option value="full">{tunnelPolicyLabels.full}</option>
          </select></label>
        </div>
        <div className="min-w-0 md:col-span-2">
          <label className="text-sm font-medium">Client Access Network<span className="text-danger">*</span><textarea className={inputClass} value={fields.client_routes} readOnly={fields.tunnel_mode === 'full'} onChange={e => change('client_routes', e.target.value)} placeholder={clientNetworkPlaceholders[fields.tunnel_mode]} rows={2} required /></label>
          {fields.tunnel_mode === 'split' && <p className="mt-2 text-sm text-dim">Each valid Client Access Network will also receive an Allow rule for any protocol and all ports. Default DROP remains in effect for other destinations.</p>}
          {fields.tunnel_mode === 'restricted_full' && <p className="mt-2 text-sm text-dim">Enter allowed IPv4 addresses or network CIDRs; URLs are not supported. Each destination receives an Allow rule; other destinations remain DROP. This mode generates 0.0.0.0/0 client routes.</p>}
        </div>
        <label className="text-sm font-medium md:col-span-2">Remarks/Tags (<span className="text-warn">Optional</span>)<textarea className={inputClass} value={fields.remark} onChange={e => change('remark', e.target.value)} maxLength={4096} rows={2} /></label>
      </fieldset>
      {error && <p role="alert" className="rounded-lg bg-danger/10 p-3 text-sm text-danger">{error}</p>}
      {notice && <p role="status" className="rounded-lg bg-accent/10 p-3 text-sm text-accent">{notice}</p>}
      {accepted?.mail_job_id && <p role="status" className="text-sm text-accent">{mailStatus.isError ? `Unable to check mail status. Delivery job: ${accepted.mail_job_id}; do not submit another creation request.` : mailStatus.data?.status === 'accepted' ? `Microsoft accepted the configuration and setup guide for ${mailStatus.data.recipient}.` : mailStatus.data?.status === 'failed' || mailStatus.data?.status === 'needs_review' || mailStatus.data?.status === 'cancelled' ? `Mail ${mailStatus.data.status === 'needs_review' ? 'needs review' : mailStatus.data.status === 'cancelled' ? 'cancelled' : 'failed'}: ${mailStatus.data.detail}` : 'Mail is queued and will be sent after provisioning succeeds.'}</p>}
      {done && <CreationCompletionProgress />}
      <div className="flex flex-wrap gap-3">
        <button type="submit" disabled={locked} aria-busy={busy} className="min-w-[113.86px] rounded-md bg-online px-4 py-2 text-sm font-semibold text-base transition hover:bg-online/85 disabled:cursor-not-allowed disabled:opacity-60">{busy ? 'Creating user…' : done ? 'User created' : 'Submit'}</button>
        {accepted && !done && <button type="button" disabled={busy} onClick={() => void checkStatus()} className="rounded-md border border-edge bg-raise px-4 py-2 text-sm text-dim transition hover:border-accent/50 hover:text-accent">Check provisioning status</button>}
        {done && <button type="button" onClick={() => { setFields(initial); setSendEmail(false); setAccessExpiry(expiryDraft()); setAfterHoursAlerts(false); setDone(false); setLocked(false); setAccepted(null); setError(null); setNotice(null); identity.current = null; submitLock.current = false; updatePending(false) }} className="rounded-md border border-edge bg-raise px-4 py-2 text-sm text-dim transition hover:border-accent/50 hover:text-accent">Create another user</button>}
        {onClose && <button type="button" disabled={busy || pending} onClick={closeForm} title={pending ? 'Creation is pending or its outcome is uncertain; check provisioning status before closing.' : 'Close and reset this form.'} className="min-w-[80.74px] rounded-lg border border-danger/40 bg-danger/15 px-4 py-2 text-sm text-danger transition hover:border-danger/60 hover:bg-danger/25 focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-danger/30 focus-visible:ring-offset-2 focus-visible:ring-offset-base disabled:cursor-not-allowed disabled:border-danger/40 disabled:bg-danger/80">Close</button>}
      </div>
    </form>
  </section>
}

export function CreationCompletionProgress({ label = 'User Created Successfully', ariaLabel = 'Successful provisioning confirmation' }: { label?: string; ariaLabel?: string } = {}) {
  const [percentage, setPercentage] = useState(() => window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 100 : 1)
  useEffect(() => {
    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)')
    if (reducedMotion.matches) return
    const timer = window.setInterval(() => {
      setPercentage(current => {
        const next = Math.min(100, current + 3)
        if (next === 100) window.clearInterval(timer)
        return next
      })
    }, 40)
    const preferenceChanged = () => { if (reducedMotion.matches) { window.clearInterval(timer); setPercentage(100) } }
    reducedMotion.addEventListener('change', preferenceChanged)
    return () => { window.clearInterval(timer); reducedMotion.removeEventListener('change', preferenceChanged) }
  }, [])
  return <div className="rounded-lg border border-online/30 bg-online/10 p-3">
    <div className="mb-2 flex items-center justify-between gap-3 text-sm font-bold text-online">
      <span>{label}</span>
      <span className="inline-flex items-center gap-2"><span>{percentage}%</span>{percentage === 100 && <svg aria-label="Completed successfully" role="img" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={3} className="h-6 w-6 text-online"><path strokeLinecap="round" strokeLinejoin="round" d="m5 12 4 4L19 6" /></svg>}</span>
    </div>
    <div role="progressbar" aria-label={ariaLabel} aria-valuemin={1} aria-valuemax={100} aria-valuenow={percentage} aria-valuetext={`${percentage}% confirmation animation; server job already succeeded`} className="h-4 overflow-hidden rounded-full bg-online/15">
      <div className="h-full rounded-full bg-online/80 transition-[width] duration-75 ease-linear motion-reduce:transition-none" style={{ width: `${percentage}%` }} />
    </div>
  </div>
}
