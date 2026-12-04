import { useEffect, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError } from '../api/http'
import { getUserDetails,saveUserDetails,type UserDetails } from '../api/userActions'
import { vpnUsersQueryKeys } from '../api/vpnUsers'
import { useAppReloadGuard } from '../hooks/useAppReloadGuard'

export function UserDetailsEditor({username,canSave,busy,begin,end}:{username:string;canSave:boolean;busy:boolean;begin:()=>boolean;end:()=>void}) {
  const client=useQueryClient()
  const query=useQuery({queryKey:['user-details',username],queryFn:()=>getUserDetails(username),refetchInterval:10000})
  const [name,setName]=useState('')
  const [email,setEmail]=useState('')
  const [remarks,setRemarks]=useState('')
  const [saving,setSaving]=useState(false)
  const [edited,setEdited]=useState(false)
  const [notice,setNotice]=useState<string|null>(null)
  const [error,setError]=useState<string|null>(null)
  const dirty=useRef(false)
  const lock=useRef(false)
  const original=useRef<UserDetails|null>(null)
  useAppReloadGuard(saving || edited,'Save or close your user detail changes before refreshing.')
  useEffect(()=>{
    if(query.data && !dirty.current && !lock.current){
      original.current=query.data;setName(query.data.actual_name??'');setEmail(query.data.email_id??'');setRemarks(query.data.remarks_tags??'')
    }
  },[query.data])
  function edit(){dirty.current=true;setEdited(true);setNotice(null);setError(null)}
  async function save(event:React.FormEvent){
    event.preventDefault()
    if(!canSave || busy || lock.current || !original.current)return
    if(!begin())return
    lock.current=true;setSaving(true);setNotice(null);setError(null)
    try{
      const result=await saveUserDetails(username,{actual_name:name,email_id:email,remarks_tags:remarks},original.current)
      original.current=result;dirty.current=false;setEdited(false)
      setName(result.actual_name??'');setEmail(result.email_id??'');setRemarks(result.remarks_tags??'')
      client.setQueryData(['user-details',username],result)
      setNotice('User details saved successfully.')
      await Promise.all([client.invalidateQueries({queryKey:vpnUsersQueryKeys.all}),client.invalidateQueries({queryKey:['policy',username]})])
    }catch(e){setError(e instanceof ApiError?e.detail:'Unable to confirm the update. Reload User Details to check the saved values before retrying.')}
    finally{lock.current=false;setSaving(false);end()}
  }
  async function reload(){
    if(busy || saving)return
    const result=await query.refetch()
    if(result.data){original.current=result.data;setName(result.data.actual_name??'');setEmail(result.data.email_id??'');setRemarks(result.data.remarks_tags??'');dirty.current=false;setEdited(false);setError(null);setNotice(null)}
  }
  const input='mt-1 w-full rounded-lg border border-edge bg-base px-3 py-2 text-sm text-ink disabled:opacity-50'
  return <form aria-label="User Details" onSubmit={save} className="mt-4 space-y-3 rounded-md border border-edge bg-panel p-4">
    <h4 className="font-semibold text-ink">User Details</h4>
    {query.isPending && <p className="text-sm text-dim">Loading user details…</p>}
    {query.isError && <p role="alert" className="text-sm text-danger">Unable to load user details.</p>}
    <fieldset disabled={!canSave || busy || saving || !query.data} className="grid gap-4 md:grid-cols-2">
      <label className="text-sm text-ink">Actual Name <span className="text-warn">(Optional)</span><input className={input} value={name} maxLength={128} autoComplete="off" onChange={e=>{edit();setName(e.target.value)}} /></label>
      <label className="text-sm text-ink">Email ID <span className="text-warn">(Optional)</span><input className={input} type="email" value={email} maxLength={254} autoComplete="off" onChange={e=>{edit();setEmail(e.target.value)}} /></label>
      <label className="text-sm text-ink md:col-span-2">Remarks/Tags <span className="text-warn">(Optional)</span><textarea className={input} value={remarks} maxLength={4096} rows={2} onChange={e=>{edit();setRemarks(e.target.value)}} /></label>
    </fieldset>
    {notice && <p role="status" className="text-sm text-online">{notice}</p>}
    {error && <p role="alert" className="text-sm text-danger">{error}</p>}
    <div className="flex flex-wrap gap-3">
      <button type="submit" disabled={!canSave || busy || saving || !query.data || !edited} aria-busy={saving} className="rounded-md bg-action px-3 py-2 text-sm text-white disabled:opacity-45">{saving?'Saving User Details…':'Save User Details'}</button>
      <button type="button" onClick={()=>void reload()} disabled={busy || saving} title="Reload saved details and discard unsaved user detail changes" className="rounded-md border border-edge bg-raise px-3 py-2 text-sm text-dim disabled:opacity-45">Reload User Details</button>
    </div>
  </form>
}
