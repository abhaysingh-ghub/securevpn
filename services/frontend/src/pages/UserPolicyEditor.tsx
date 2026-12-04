import { useEffect, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError } from '../api/http'
import type { VpnUserListItem } from '../api/vpnUsers'
import { getUserPolicy, saveUserPolicy, saveUserAccessSettings, type UserAccessSettings, type UserPolicy, type PolicyRule, type VpnConnection } from '../api/userActions'
import { getCreationJob } from '../api/vpnUserCreate'
import { CreationCompletionProgress } from './CreateVpnUserForm'
import { policySavePayload, parsePolicyClientRoutes } from './policySaveValidation'
import { RestrictedFullTunnelRoutes } from './RestrictedFullTunnelRoutes'

import { AccessExpiryPicker } from '../components/AccessExpiryPicker'
import { AfterHoursAlertCheckbox } from '../components/AfterHoursAlertCheckbox'
import { VpnConnectionPicker } from '../components/VpnConnectionPicker'
import { expiryDraft, expiryValue, expiryIstLabel } from '../api/accessExpiry'

import { useAppReloadGuard } from '../hooks/useAppReloadGuard'
import { UserDetailsEditor } from './UserDetailsEditor'

export function UserPolicyEditor({user,permissions,busy,begin,end,onSaved,onClose}:{
  user:VpnUserListItem;permissions:readonly string[];busy:boolean;begin:()=>boolean;end:()=>void;onSaved:()=>void;onClose:()=>void;
}) {
  const client=useQueryClient()
  const query=useQuery({queryKey:['policy',user.username],queryFn:()=>getUserPolicy(user.username),refetchInterval:10000})
  const [policy,setPolicy]=useState<UserPolicy|null>(null)
  const [routes,setRoutes]=useState('')
  const [accessExpiry,setAccessExpiry]=useState(()=>expiryDraft())
  const [removeExpiry, setRemoveExpiry] = useState(false)
  const [savedAlerts, setSavedAlerts] = useState(false)
  const [changeAlerts, setChangeAlerts] = useState(false)
  const [connectionChoice, setConnectionChoice] = useState<VpnConnection | null>(null)
  const policyDirty=useRef(false)
  const [error,setError]=useState<string|null>(null)
  const [notice,setNotice]=useState<string|null>(null)
  const [jobId,setJobId]=useState<string|null>(null)
  const [completed,setCompleted]=useState(false)
  const [saving,setSaving]=useState(false)
  const dirty=useRef(false)
  const lock=useRef(false)
  const identity=useRef<{signature:string;key:string}|null>(null)
  const hasChanges = policyDirty.current || accessExpiry.enabled || removeExpiry || changeAlerts || connectionChoice !== null
  useAppReloadGuard(busy || saving || (hasChanges && !completed),
    busy || saving ? 'A policy operation is pending. Wait for its result, then click Refresh again.' : 'Your access policy has unsaved changes. Save or close it, then click Refresh again.')
  useEffect(() => {
    if (query.data && !lock.current && !dirty.current) {
      setPolicy(query.data.policy)
      setRoutes(query.data.policy.client_allowed_ips.join('\n'))
      setAccessExpiry({...expiryDraft(query.data.expires_at),enabled:false})
      setSavedAlerts(query.data.after_hours_alerts === true)
    }
  }, [query.data])
  const canSave=permissions.includes('policy.manage') && ['active','disabled'].includes(user.status) && Boolean(user.peer.id)
  const canEditPolicy=canSave && user.status==='active' && user.peer.desired_state==='enabled'
  function clearChanges() {
    if (changeAlerts) setSavedAlerts(!savedAlerts)
    policyDirty.current = false
    dirty.current = false
    setAccessExpiry(current=>({...current,enabled:false,quarterly:false}))
    setRemoveExpiry(false)
    setChangeAlerts(false)
    setConnectionChoice(null)
  }
  function markEdited(){policyDirty.current=true;dirty.current=true;setCompleted(false)}
  function editPolicy(next:UserPolicy){markEdited();setPolicy(next)}
  function ruleChange(index:number,key:keyof PolicyRule,value:string|number|null|boolean){markEdited();setPolicy(p=>p?{...p,rules:p.rules.map((r,i)=>i===index?{...r,[key]:value}:r)}:p)}
  function mapNetworks() {
    if (!policy) return
    try {
      const next = policySavePayload(policy, routes)
      if (next.rules.length !== policy.rules.length) editPolicy({...policy,rules:next.rules})
    } catch { /* Keep incomplete input editable; submit reports validation errors. */ }
  }
  let missingNetworkRules:PolicyRule[]=[]
  let addedClientRoutes:string[]=[]
  if (policy) {
    try {
      const entered = new Set(parsePolicyClientRoutes(routes))
      const preview = policySavePayload(policy,routes)
      missingNetworkRules = preview.rules.slice(policy.rules.length)
      addedClientRoutes = preview.client_allowed_ips.filter(route=>!entered.has(route))
    } catch { /* Validate on submit. */ }
  }
  async function checkJob(id:string) {
    const job=await getCreationJob(id)
    if(job.id!==id || job.resource_id!==query.data?.peer_id)throw new Error('Unexpected policy job')
    setNotice(`Policy job ${id}: ${job.status}.`)
    if(!['success','failed','cancelled'].includes(job.status))return false
    lock.current=false;setSaving(false);end();setJobId(null)
    if(job.status==='success'){clearChanges();setCompleted(true);setError(null);setNotice(`Access policy saved for ${user.username}. Provisioning succeeded (job ${id}).`);await client.invalidateQueries({queryKey:['policy']});onSaved()}
    else setError(`Policy job ${job.status}. Check job ${id} before retrying; no regeneration was requested.`)
    return true
  }
  async function save(event:React.FormEvent) {
    event.preventDefault()
    if(!policy || !canSave || !hasChanges || lock.current || busy || completed) return
    let payload:UserPolicy
    const settings: UserAccessSettings = {}
    try {
      if (accessExpiry.enabled || removeExpiry) {
        settings.expires_at = expiryValue(accessExpiry)
        settings.access_expiry_quarterly = Boolean(accessExpiry.enabled && accessExpiry.quarterly)
      }
      if (changeAlerts) settings.after_hours_alerts = !savedAlerts
      if (connectionChoice !== null) settings.vpn_connection = connectionChoice
      payload = {...(policyDirty.current ? policySavePayload(policy,routes) : policy), ...settings}
    } catch(validation){setError(validation instanceof Error?validation.message:'Check the client access networks.');setNotice(null);setCompleted(false);return}
    if(policyDirty.current && !canEditPolicy){setError('Enable this user before changing tunnel rules. Access expiry can be saved independently.');return}
    if(!begin()) return
    lock.current=true;setSaving(true);setCompleted(false);setError(null);setNotice(policyDirty.current ? 'Queuing access-policy update…' : 'Saving access settings…')
    let accepted=false;let terminal=false
    const signature=JSON.stringify(payload)
    if(identity.current?.signature!==signature)identity.current={signature,key:crypto.randomUUID()}
    try {
      if(!policyDirty.current){
        await saveUserAccessSettings(user.username, settings)
        clearChanges();setCompleted(true);setNotice(connectionChoice && connectionChoice !== query.data?.vpn_connection
          ? 'VPN connection saved. Regenerate and download a new configuration when the user is ready to switch.' : 'Access settings saved.')
        await client.invalidateQueries({queryKey:['policy']});onSaved();terminal=true;return
      }
      const queued=await saveUserPolicy(user.username,payload,identity.current!.key);accepted=true
      if(!queued.job_id)throw new Error('Missing job ID')
      setJobId(queued.job_id)
      const deadline=Date.now()+90_000
      while(Date.now()<deadline){
        if(await checkJob(queued.job_id)){terminal=true;return}
        await new Promise(resolve=>window.setTimeout(resolve,2000))
      }
      setError(`Policy update is still pending. Check the job before submitting again; no duplicate request was sent.`)
    }catch(e){
      if(!accepted && e instanceof ApiError && [401,403,404,409,422].includes(e.status))terminal=true
      setError(e instanceof ApiError?`Policy update failed (HTTP ${e.status}): ${e.detail}`:'Policy outcome is uncertain. Inspect the existing job before submitting again.')
    }finally{if(terminal && lock.current){lock.current=false;setSaving(false);end()}}
  }
  const input='mt-1 w-full rounded-lg border border-edge px-3 py-2 text-sm'
  return <section className="m-5 rounded-md border border-action/30 p-4">
    <h3 className="font-semibold">User Configuration and Access Policy — {user.username}</h3>
    <UserDetailsEditor username={user.username} canSave={canSave} busy={busy} begin={begin} end={end} />
    {query.isPending && <p>Loading access policy…</p>}
    {query.isError && <p role="alert">Unable to load policy: {query.error instanceof ApiError?query.error.detail:'refresh and check your permission.'}</p>}
    {query.data?.regeneration_required && <p className="mt-2 text-sm">Client routes changed: regenerate and download a new configuration.</p>}
    {!canSave && <p className="text-sm">Editing requires policy.manage and an allocated, non-deleted user.</p>}
    {policy && <form onSubmit={e=>void save(e)} className="mt-3 space-y-3">
      <h4 className="font-semibold text-ink">Access Policy</h4>
      {query.data?.vpn_connection && query.data.failover_endpoint && <VpnConnectionPicker value={connectionChoice} savedConnection={query.data.vpn_connection}
        endpoint={connectionChoice === 'airtel' ? query.data.airtel_endpoint : connectionChoice === 'failover' ? query.data.failover_endpoint ?? 'Azure relay' : undefined}
        disabled={busy || saving || !canSave} onChange={value => { dirty.current=true;setCompleted(false);setConnectionChoice(value) }} />}
      {query.data?.vpn_connection_pending && <p className="text-sm text-dim">The saved VPN connection differs from the current config. Regenerate and download a new configuration to use it.</p>}
      <fieldset disabled={busy || !canEditPolicy} className="space-y-3">
        <label className="block text-sm">Tunnel Policy Name<input className={input} value={policy.policy_name} onChange={e=>editPolicy({...policy,policy_name:e.target.value})}/></label>
        <label className="block text-sm">Tunnel Policy<select className={input} value={policy.tunnel_mode} onChange={e=>{const mode=e.target.value as UserPolicy['tunnel_mode'];editPolicy({...policy,tunnel_mode:mode,default_action:mode==='full'?'allow':'drop'});if(mode!=='split')setRoutes('0.0.0.0/0')}}><option value="split">Split Tunnel (Only Selected Destinations, e.g. 10.50.0.X or 10.51.0.X)</option><option value="restricted_full">Restricted Full Tunnel (Only Explicitly Allowed Destinations; Everything Else DROP)</option><option value="full">Full Tunnel (Internet and Internal Resources through VPN Server)</option></select></label>
        {policy.tunnel_mode === 'restricted_full' ? <RestrictedFullTunnelRoutes rules={policy.rules} /> :
          <label className="block text-sm">Client Access Network<textarea className={input} value={routes} onChange={e=>{markEdited();setRoutes(e.target.value)}} onBlur={mapNetworks} rows={3}/></label>}
        <p className="text-sm">Default Action - {policy.default_action.toUpperCase()} "Rules apply to destination traffic; Client routes alone do not grant access".</p>
        {policy.tunnel_mode==='split' && <p className="text-sm text-dim">Allow rules for subnets within 10.0.0.0/16 add the matching client routes on save. For example, enter 10.0.45.0/24 for the 10.0.45.x subnet. Existing rule restrictions and DROP precedence are preserved.</p>}
        {addedClientRoutes.length>0 && <p className="text-sm text-accent" role="status">Saving will add these Client Access Networks: {addedClientRoutes.join(', ')}.</p>}
        {missingNetworkRules.length>0 && <div className="rounded-lg border border-warn/30 bg-warn/10 p-3 text-sm" role="status">Not applied yet. Saving will add these Allow destinations: {missingNetworkRules.map(rule=>rule.destination_value).join(', ')} (any protocol, all ports).</div>}
        {policy.rules.map((r,index)=><div key={index} className="grid gap-2 rounded-lg border p-3 md:grid-cols-3">
          <label className="text-sm">Rule:{index+1} - Destination Address<input className={input} value={r.destination_value} onChange={e=>{ruleChange(index,'destination_value',e.target.value);ruleChange(index,'destination_type',e.target.value.includes('/')?'cidr':'ip')}}/></label>
          <label className="text-sm">Rule:{index+1} - Protocol<select className={input} value={r.protocol} onChange={e=>{ruleChange(index,'protocol',e.target.value);if(!['tcp','udp'].includes(e.target.value)){ruleChange(index,'port_start',null);ruleChange(index,'port_end',null)}}}><option value="any">Any protocol</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option></select></label>
          <label className="text-sm">Rule:{index+1} - Action<select className={input} value={r.action} onChange={e=>ruleChange(index,'action',e.target.value)}><option value="allow">Allow</option><option value="drop">Drop</option></select></label>
          <label className="text-sm">Rule:{index+1} - Source Port<input className={input} type="number" min={1} max={65535} disabled={!['tcp','udp'].includes(r.protocol)} value={r.port_start??''} onChange={e=>ruleChange(index,'port_start',e.target.value?Number(e.target.value):null)}/></label>
          <label className="text-sm">Rule:{index+1} - Destination Port<input className={input} type="number" min={1} max={65535} disabled={!['tcp','udp'].includes(r.protocol)} value={r.port_end??''} onChange={e=>ruleChange(index,'port_end',e.target.value?Number(e.target.value):null)}/></label>
          <button type="button" onClick={()=>editPolicy({...policy,rules:policy.rules.filter((_,i)=>i!==index)})} className="text-sm text-danger">Remove rule {index+1}</button>
        </div>)}
        <button type="button" onClick={()=>editPolicy({...policy,rules:[...policy.rules,{priority:(policy.rules.length+1)*100,destination_type:'cidr',destination_value:'',protocol:'any',port_start:null,port_end:null,action:'allow',enabled:true}]})} className="rounded-md border border-edge bg-raise text-dim transition hover:border-accent/50 hover:text-accent px-3 py-2 text-sm">Add Allow Rule</button>
      </fieldset>
      {query.data?.expires_at && <p className="text-sm text-dim">Current access expiry · {expiryIstLabel(query.data.expires_at)}</p>}
      <AccessExpiryPicker value={accessExpiry} onChange={next=>{
        dirty.current=true;setCompleted(false);setRemoveExpiry(false);setAccessExpiry(next)
      }} disabled={busy || !canSave} />
      <AfterHoursAlertCheckbox checked={changeAlerts} turnOff={savedAlerts} disabled={busy || !canSave}
        onChange={checked=>{dirty.current=true;setCompleted(false);setChangeAlerts(checked)}} />
      {query.data?.expires_at && <label className="flex items-center gap-2 text-sm text-ink">
        <input type="checkbox" checked={removeExpiry} disabled={busy || !canSave} className="h-4 w-4 accent-action"
          onChange={event=>{
            dirty.current=true;setCompleted(false);setRemoveExpiry(event.target.checked)
            if (event.target.checked) setAccessExpiry(current=>({...current,enabled:false,quarterly:false}))
          }} />
        Remove Access Expiry <span className="text-warn">(Optional)</span>
      </label>}
      {query.data?.expiry_reminder && <div className="rounded-md border border-edge bg-base p-3 text-xs text-dim">
        <p className="font-semibold text-ink">Expiry Reminder: {{scheduled:'Scheduled',queued:'Queued',sending:'Sending',accepted:'Accepted by Microsoft',failed:'Failed',skipped:'Skipped',cancelled:'Cancelled',needs_review:'Needs review'}[query.data.expiry_reminder.status]}</p>
        <p className="mt-1">Reminder time: {expiryIstLabel(query.data.expiry_reminder.due_at)}</p>
        {query.data.expiry_reminder.recipient && <p className="mt-1">To: {query.data.expiry_reminder.recipient}</p>}
        {query.data.expiry_reminder.detail && <p className="mt-1">{query.data.expiry_reminder.detail}</p>}
      </div>}
      {error && <p role="alert" className="rounded-lg border border-danger/30 bg-danger/10 p-3 text-sm text-danger">{error}</p>}
      {notice && <p role="status" className="rounded-lg bg-accent/10 p-3 text-sm text-accent">{notice}</p>}
      {jobId && <button type="button" onClick={()=>void checkJob(jobId).catch(()=>setError(`Unable to read job ${jobId}. No new request was sent.`))} className="rounded-md border border-edge bg-raise text-dim transition hover:border-accent/50 hover:text-accent px-3 py-2 text-sm">Check policy job status</button>}
      {completed && <CreationCompletionProgress label="Access Policy Updated Successfully" ariaLabel="Successful policy update confirmation" />}
      <button type="submit" disabled={busy || !canSave || !hasChanges || completed} aria-busy={saving} className="rounded-md bg-action px-3 py-2 text-sm text-white transition hover:bg-action-hi disabled:opacity-50">{saving?'Saving Access Policy…':completed?'Policy Saved':'Save Access Policy'}</button>
      <button type="button" disabled={busy} onClick={onClose} className="ml-3 rounded-md border border-edge bg-raise text-dim transition hover:border-accent/50 hover:text-accent px-3 py-2 text-sm">Close Policy</button>
    </form>}
  </section>
}
