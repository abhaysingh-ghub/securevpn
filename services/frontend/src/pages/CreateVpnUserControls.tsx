import { useEffect, useRef, useState, type KeyboardEvent } from 'react'
import { ChevronDown } from 'lucide-react'
import { Link } from 'react-router-dom'
import { CreateVpnUserForm } from './CreateVpnUserForm'

export function CreateVpnUserControls({permissions,hideTrigger,onCreated}:{permissions:readonly string[];hideTrigger?:boolean;onCreated:(username:string)=>void}) {
  const [menuOpen,setMenuOpen]=useState(false)
  const [formOpen,setFormOpen]=useState(false)
  const container=useRef<HTMLDivElement>(null)
  const trigger=useRef<HTMLButtonElement>(null)
  const single=useRef<HTMLButtonElement>(null)
  const bulk=useRef<HTMLAnchorElement>(null)
  const formContainer=useRef<HTMLDivElement>(null)
  useEffect(()=>{
    if(!menuOpen)return
    single.current?.focus()
    const outside=(event:PointerEvent)=>{if(event.target instanceof Node && !container.current?.contains(event.target))setMenuOpen(false)}
    document.addEventListener('pointerdown',outside)
    return ()=>document.removeEventListener('pointerdown',outside)
  },[menuOpen])
  useEffect(()=>{if(formOpen)formContainer.current?.querySelector('input')?.focus()},[formOpen])
  function menuKeys(event:KeyboardEvent<HTMLDivElement>) {
    if(!menuOpen)return
    if(event.key==='Escape'){event.preventDefault();setMenuOpen(false);trigger.current?.focus()}
    else if(['ArrowDown','ArrowUp','Home','End'].includes(event.key)){event.preventDefault();if(event.key==='Home')single.current?.focus();else if(event.key==='End')bulk.current?.focus();else if(document.activeElement===single.current)bulk.current?.focus();else single.current?.focus()}
    else if(event.key==='Tab')setMenuOpen(false)
  }
  if(!permissions.includes('vpn_user.bulk_create'))return null
  return <>
    <div ref={container} hidden={hideTrigger} onKeyDown={menuKeys} className="relative w-fit">
      <button ref={trigger} type="button" aria-haspopup="menu" aria-expanded={menuOpen} aria-controls={menuOpen?'create-vpn-users-menu':undefined}
        onClick={()=>setMenuOpen(open=>!open)} onKeyDown={event=>{if(['ArrowDown','ArrowUp'].includes(event.key)){event.preventDefault();setMenuOpen(true)}}}
        className="inline-flex items-center gap-2 rounded-md bg-action px-4 py-2 text-sm font-medium text-white hover:bg-action-hi focus:outline-none focus:ring-4 focus:ring-action/20">
        Create VPN USERS<ChevronDown size={16} aria-hidden="true" />
      </button>
      {menuOpen && <div id="create-vpn-users-menu" role="menu" aria-label="Create VPN USERS" className="absolute left-0 top-full z-20 mt-2 min-w-64 rounded-md border border-edge bg-panel p-1 vx-surface">
        <button ref={single} type="button" role="menuitem" onClick={()=>{setMenuOpen(false);setFormOpen(true)}} className="block w-full rounded-lg px-3 py-2 text-left text-sm text-ink hover:bg-accent/10 focus:bg-accent/10 focus:outline-none">Single VPN User</button>
        <Link ref={bulk} to="/bulk-imports" role="menuitem" onClick={()=>setMenuOpen(false)} className="block w-full rounded-lg px-3 py-2 text-left text-sm text-ink hover:bg-accent/10 focus:bg-accent/10 focus:outline-none">Bulk VPN User</Link>
      </div>}
    </div>
    {formOpen && <div ref={formContainer}><CreateVpnUserForm permissions={permissions} onCreated={onCreated} onClose={()=>{setFormOpen(false);trigger.current?.focus()}} /></div>}
  </>
}
