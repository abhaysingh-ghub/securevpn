import { useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import type { VpnUserListItem } from '../api/vpnUsers'
import { vpnUsersQueryKeys } from '../api/vpnUsers'
import { getUserPolicy, saveUserExpiry } from '../api/userActions'
import { ApiError } from '../api/http'
import { expiryDraft, expiryExactLabel, extensionValue, istLocal } from '../api/accessExpiry'
import { AccessExpiryPicker } from '../components/AccessExpiryPicker'
import { useAppReloadGuard } from '../hooks/useAppReloadGuard'

export function ExtendVpnAccess({user,busy,begin,end,onClose}:{user:VpnUserListItem;busy:boolean;begin:()=>boolean;end:()=>void;onClose:()=>void}) {
  const client=useQueryClient()
  const query=useQuery({queryKey:['policy',user.username],queryFn:()=>getUserPolicy(user.username)})
  const [draft,setDraft]=useState(()=>({...expiryDraft(user.expires_at),enabled:true}))
  const [dirty,setDirty]=useState(false)
  const [saving,setSaving]=useState(false)
  const [saved,setSaved]=useState(false)
  const [error,setError]=useState<string|null>(null)
  const lock=useRef(false)
  useAppReloadGuard(saving || (dirty && !saved),'Save or close the VPN access extension before refreshing.')
  const previous=query.data?.expires_at ?? query.data?.access_expired_at ?? null
  async function save(event:React.FormEvent){
    event.preventDefault()
    if(lock.current || busy || !query.data || saved)return
    setError(null)
    let value:string
    try {value=extensionValue(draft,previous)} catch(e){setError((e as Error).message);return}
    if(!begin())return
    lock.current=true;setSaving(true)
    try {
      const latest=await getUserPolicy(user.username)
      value=extensionValue(draft,latest.expires_at ?? latest.access_expired_at)
      await saveUserExpiry(user.username,value)
      setSaved(true);setDirty(false)
      await Promise.all([client.invalidateQueries({queryKey:vpnUsersQueryKeys.all}),client.invalidateQueries({queryKey:['policy']}),client.invalidateQueries({queryKey:['dashboard']})])
    } catch(e){setError(e instanceof ApiError?e.detail:e instanceof Error?e.message:'Unable to save the extension. Refresh user status before retrying.')}
    finally {lock.current=false;setSaving(false);end()}
  }
  return <form onSubmit={save} aria-label="Extend VPN Access" className="m-5 space-y-4 rounded-lg border border-edge bg-panel p-4">
    <h2 className="font-semibold text-ink">Extend VPN Access — {user.username}</h2>
    {query.isPending && <p className="text-sm text-dim">Loading current access expiry…</p>}
    {query.isError && <p role="alert" className="text-sm text-danger">Unable to load current access expiry. Close and try again.</p>}
    {query.data && <>
      <p className="text-sm text-dim">{previous?`Current access expiry: ${expiryExactLabel(istLocal(Date.parse(previous)))}`:'This user has no access expiry. Choose a future date and time to set one.'}</p>
      <AccessExpiryPicker value={draft} onChange={next=>{setDraft(next);setDirty(true);setSaved(false)}} disabled={busy || saving || saved} extension embedded />
      <p className="text-sm text-accent">New access expiry: {expiryExactLabel(draft.local)}</p>
      {user.status==='disabled' && <p className="text-sm text-warn">This user is disabled. After saving, use Enable to restore VPN access manually.</p>}
    </>}
    {error && <p role="alert" className="text-sm text-danger">{error}</p>}
    {saved && <p role="status" className="text-sm text-online">VPN access expiry extended successfully. The reminder schedule will update automatically.</p>}
    <div className="flex gap-3">
      <button type="submit" disabled={!query.data || busy || saving || saved} className="rounded-md bg-action px-3 py-2 text-sm text-white disabled:opacity-45">{saving?'Saving…':saved?'Extension Saved':'Save Extension'}</button>
      <button type="button" disabled={busy || saving} onClick={onClose} className="rounded-md border border-edge bg-raise px-3 py-2 text-sm text-dim">Close Extension</button>
    </div>
  </form>
}
