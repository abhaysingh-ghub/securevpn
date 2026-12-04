import { useRef, useState, type Ref } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, UserMinus, UsersRound, X } from 'lucide-react'
import { ApiError } from '../api/http'
import { addContributor, contributorsKey, getContributors, removeContributors, type Contributor } from '../api/contributors'
import { useCurrentUser } from '../auth/useCurrentUser'
import { useAppReloadGuard } from '../hooks/useAppReloadGuard'
import './contributors.css'

const button='inline-flex items-center justify-center gap-2 rounded-md border border-edge bg-raise px-3 py-2 text-xs font-medium text-ink hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-50'
const primary=button.replace('border-edge bg-raise','border-action bg-action').replace('text-ink','text-white')

export function ContributorsDialog({ dialogRef }: { dialogRef: Ref<HTMLDialogElement> }) {
  const user=useCurrentUser()
  const canManage=user.data?.user.permissions.includes('console_user.manage')??false
  const client=useQueryClient()
  const query=useQuery({queryKey:contributorsKey,queryFn:getContributors,enabled:!!user.data,refetchInterval:10000})
  const [adding,setAdding]=useState(false),[removing,setRemoving]=useState(false)
  const [name,setName]=useState(''),[selected,setSelected]=useState<Contributor[]>([])
  const [confirm,setConfirm]=useState(false),[busy,setBusy]=useState(false)
  const [error,setError]=useState<string|null>(null),[notice,setNotice]=useState<string|null>(null)
  const lock=useRef(false)
  const confirmCancel=useRef<HTMLButtonElement>(null)
  useAppReloadGuard(busy || (adding&&!!name.trim()) || selected.length>0,'Finish or cancel your contributor changes before refreshing.')
  const items=query.data?.items??[]
  function reset(){setAdding(false);setRemoving(false);setName('');setSelected([]);setConfirm(false);setError(null);setNotice(null)}
  async function save(event:React.FormEvent){
    event.preventDefault()
    if(!canManage || lock.current || !name.trim())return
    lock.current=true;setBusy(true);setError(null);setNotice(null)
    try {
      const result=await addContributor(name)
      client.setQueryData<{items:Contributor[]}>(contributorsKey,old=>({items:[...(old?.items??[]).filter(item=>item.id!==result.id),result]}))
      setName('');setAdding(false);setNotice('Contributor added successfully.')
      await client.invalidateQueries({queryKey:contributorsKey})
    }catch(e){setError(e instanceof ApiError?e.detail:'Unable to confirm the save. Reload the list before trying again.')}
    finally{lock.current=false;setBusy(false)}
  }
  async function remove(){
    if(!canManage || lock.current || !confirm || !selected.length)return
    lock.current=true;setBusy(true);setError(null);setNotice(null)
    const ids=selected.map(item=>item.id)
    try {
      const result=await removeContributors(ids)
      client.setQueryData<{items:Contributor[]}>(contributorsKey,old=>({items:(old?.items??[]).filter(item=>!ids.includes(item.id))}))
      setSelected([]);setConfirm(false);setRemoving(false)
      setNotice(`${result.removed} contributor${result.removed===1?'':'s'} removed successfully.`)
      await client.invalidateQueries({queryKey:contributorsKey})
    }catch(e){
      setError(e instanceof ApiError?e.detail:'Unable to confirm removal. Reload the list before trying again.')
      if(e instanceof ApiError && e.status===409){setConfirm(false);setSelected([]);await client.invalidateQueries({queryKey:contributorsKey})}
    }finally{lock.current=false;setBusy(false)}
  }
  return (
    <dialog ref={dialogRef} id="vpn-contributors" aria-labelledby="vpn-contributors-title" onClose={reset}
      onCancel={event=>{if(lock.current)event.preventDefault()}}
      className="m-auto max-h-[calc(100dvh-2rem)] w-[calc(100%-2rem)] max-w-[40rem] overflow-y-auto rounded-xl border border-edge bg-panel p-0 text-ink shadow-xl backdrop:bg-slate-950/50">
      <header className="relative border-b border-edge bg-linear-to-br from-accent/10 via-panel to-panel px-5 pt-5 pb-4 sm:px-6">
        <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-lg border border-edge bg-panel text-accent"><UsersRound size={20} aria-hidden="true" /></div>
        <form method="dialog"><button type="submit" aria-label="Close Contributors" autoFocus disabled={busy}
          className="absolute top-2.5 right-2.5 grid h-11 w-11 place-items-center rounded-md text-dim hover:bg-raise hover:text-ink focus-visible:outline-2 focus-visible:outline-accent disabled:opacity-50"><X size={21} aria-hidden="true" /></button></form>
        <h2 id="vpn-contributors-title" className="text-2xl font-bold tracking-tight sm:text-3xl">Contributors</h2>
        <p className="mt-2 text-sm text-dim">Thank you for contributing to <span className="font-semibold text-ink">ZeroHack<span className="vx-contributors-vpn">VPN</span></span>.</p>
        {canManage&&<div className="mt-4 flex flex-wrap gap-2">
          <button type="button" className={button+' vx-contributors-action'} disabled={busy||adding||removing||!query.data} onClick={()=>{reset();setAdding(true)}}><Plus size={12} aria-hidden="true"/>Add Contributor</button>
          <button type="button" className={button+' vx-contributors-action'} disabled={busy||adding||removing||!items.length} onClick={()=>{reset();setRemoving(true)}}><UserMinus size={12} aria-hidden="true"/>Remove Contributors</button>
        </div>}
      </header>
      <div className="px-5 sm:px-6">
        {adding&&<form onSubmit={save} aria-label="Add Contributor" className="mt-4 rounded-lg border border-edge bg-base p-3">
          <label className="block text-sm font-medium">Contributor Name<input autoFocus maxLength={128} value={name} disabled={busy} onChange={e=>setName(e.target.value)} autoComplete="off" required className="mt-2 w-full rounded-md border border-edge bg-panel px-3 py-2 text-sm"/></label>
          <div className="mt-3 flex gap-2"><button className={primary} type="submit" disabled={busy||!name.trim()}>{busy?'Saving…':'Save'}</button><button className={button} type="button" disabled={busy} onClick={reset}>Cancel</button></div>
        </form>}
        {removing&&!confirm&&<div className="mt-4 flex flex-wrap items-center gap-2"><p className="mr-auto text-xs text-dim">Select names to remove · {selected.length} selected</p><button type="button" className={button+' text-danger'} disabled={busy||!selected.length} onClick={()=>{setError(null);setConfirm(true);window.requestAnimationFrame(()=>confirmCancel.current?.focus())}}>Delete Selected</button><button type="button" className={button} disabled={busy} onClick={reset}>Cancel</button></div>}
        {confirm&&<section aria-labelledby="contributors-confirm-title" className="mt-4 rounded-lg border border-danger/40 bg-danger/5 p-4">
          <h3 id="contributors-confirm-title" className="text-sm font-semibold">Delete selected contributors?</h3>
          <p className="mt-2 text-xs text-dim">The following names will be removed from the Contributors list:</p>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">{selected.map(item=><li key={item.id}>{item.name}</li>)}</ul>
          <div className="mt-3 flex gap-2"><button type="button" className={button+' border-danger/40 text-danger'} disabled={busy} onClick={()=>void remove()}>{busy?'Deleting…':'Confirm Delete'}</button><button ref={confirmCancel} type="button" className={button} disabled={busy} onClick={()=>setConfirm(false)}>Cancel</button></div>
        </section>}
        {error&&<p role="alert" className="mt-3 text-sm text-danger">{error}</p>}
        {notice&&<p role="status" className="mt-3 text-sm text-online">{notice}</p>}
        {query.isPending&&<p className="py-4 text-sm text-dim">Loading contributors…</p>}
        {query.isError&&<div role="alert" className="py-4 text-sm text-danger">Unable to refresh contributors. <button type="button" className="underline" onClick={()=>void query.refetch()}>Retry</button></div>}
        {query.isSuccess&&!items.length&&<p className="py-4 text-sm text-dim">No contributors added yet.</p>}
      </div>
      <ul aria-label="Contributors list" className="grid gap-x-6 px-5 pt-2 pb-4 text-sm sm:grid-cols-2 sm:px-6">
        {items.map(item=><li key={item.id} className="flex min-w-0 items-center gap-3 border-t border-edge py-2.5 first:border-t-0 sm:[&:nth-child(2)]:border-t-0">
          {removing&&<input type="checkbox" aria-label={`Select ${item.name}`} disabled={busy||confirm} checked={selected.some(value=>value.id===item.id)} onChange={event=>setSelected(old=>event.target.checked?[...old,item]:old.filter(value=>value.id!==item.id))} className="shrink-0 accent-action"/>}
          <span aria-hidden="true" className="grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-accent/10 font-mono text-xs font-semibold text-accent">{item.initials}</span>
          <span className="break-words font-semibold text-ink">{item.name}</span>
        </li>)}
      </ul>
    </dialog>
  )
}
