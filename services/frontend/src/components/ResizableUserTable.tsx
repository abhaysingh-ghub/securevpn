import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import '../styles/vpnUserTable.css'

const columns = [
  { label:'Select', width:44, min:44 },
  { label:'Username', width:200, min:140 },
  { label:'Actual Name', width:190, min:120 },
  { label:'Email', width:260, min:160 },
  { label:'VPN IP', width:150, min:120 },
  { label:'Client Access Network', width:260, min:170 },
  { label:'Public IP/Location', width:300, min:200 },
  { label:'User Status', width:160, min:150 },
  { label:'RX/TX Transmits', width:360, min:180 },
  { label:'Runtime / Last Seen', width:210, min:160 },
]
const storageKey='zerohackvpn.vpn-users.column-widths.v1'
const defaults=columns.map(column=>column.width)
const bounded=(index:number,value:number)=>index===0 ? 44 : Math.max(columns[index].min,Math.min(900,Math.round(value)))

function savedWidths():number[] {
  try {
    const saved:unknown=JSON.parse(localStorage.getItem(storageKey) ?? 'null')
    if (Array.isArray(saved) && saved.length===columns.length && saved.every(x=>typeof x==='number' && Number.isFinite(x))) {
      return saved.map((value,index)=>bounded(index,value as number))
    }
  } catch { /* A disabled or invalid preference store must not block the table. */ }
  return [...defaults]
}

export function ResizableUserTable({selectAll,children,compact,onScrollStateChange}: {
  selectAll: ReactNode
  children: ReactNode
  compact: boolean
  onScrollStateChange: (scrolled: boolean) => void
}) {
  const [widths,setWidths]=useState(savedWidths)
  const [resizing,setResizing]=useState<number|null>(null)
  const drag=useRef<{index:number;pointer:number;start:number;width:number}|null>(null)
  const viewport=useRef<HTMLDivElement>(null)
  const table=useRef<HTMLTableElement>(null)
  const rail=useRef<HTMLDivElement>(null)
  const expectedRailScroll=useRef<number|null>(null)
  const [dock,setDock]=useState({visible:false,left:0,width:0,bottom:12})
  const [headerOffset,setHeaderOffset]=useState(0)
  const [listMaxHeight,setListMaxHeight]=useState(520)
  const total=widths.reduce((sum,width)=>sum+width,0)

  useEffect(()=>{
    try { localStorage.setItem(storageKey,JSON.stringify(widths)) } catch { /* Keep session resizing usable. */ }
  },[widths])

  const syncRail=useCallback(()=>{
    const body=viewport.current,bar=rail.current
    if (!body) return
    const range=body.scrollWidth-body.clientWidth
    if (bar) {
      const next=range>0 ? body.scrollLeft/range*(bar.scrollWidth-bar.clientWidth) : 0
      if (Math.abs(bar.scrollLeft-next)>1) {
        expectedRailScroll.current=next
        bar.scrollLeft=next
      }
    }
  },[])

  useEffect(()=>{
    const body=viewport.current
    if (!body) return
    let frame=0
    const measure=()=>{
      frame=0
      const rect=body.getBoundingClientRect()
      const headerBottom=document.querySelector('header')?.getBoundingClientRect().bottom ?? 80
      // Keep the footer and the controls above the table in view. Only user rows
      // scroll vertically; the existing sticky column headings stay in this pane.
      const available=Math.max(180,Math.floor(window.innerHeight-Math.max(rect.top,headerBottom)-96))
      // Keep the bottom padding scrollable when the expanded viewport fits every row.
      // Otherwise the browser can reset scrollTop and immediately reopen the heading.
      const maxHeight = compact ? Math.min(available, table.current?.offsetHeight ?? available) : available
      setListMaxHeight(before=>before===maxHeight ? before : maxHeight)
      const headerTop=Math.max(0,Math.min(headerBottom-rect.top,body.clientHeight-64))
      setHeaderOffset(before=>before===headerTop ? before : headerTop)
      const left=Math.max(8,rect.left)
      const width=Math.max(0,Math.min(window.innerWidth-8,rect.right)-left)
      const visible=width>100 && rect.top<window.innerHeight-65 && rect.bottom>Math.max(0,headerBottom)+70
        && body.scrollWidth>body.clientWidth+1
      const next={visible,left,width,bottom:Math.max(12,window.innerHeight-rect.bottom+8)}
      setDock(before=>Object.keys(next).every(key=>before[key as keyof typeof next]===next[key as keyof typeof next]) ? before : next)
      syncRail()
    }
    const schedule=()=>{if (!frame) frame=window.requestAnimationFrame(measure)}
    const observer=new ResizeObserver(schedule)
    observer.observe(body)
    const managementSection=body.closest('section')
    if (managementSection) observer.observe(managementSection)
    const operationalHeader=document.querySelector('header')
    if (operationalHeader) observer.observe(operationalHeader)
    if (table.current) observer.observe(table.current)
    window.addEventListener('resize',schedule)
    window.addEventListener('scroll',schedule,true)
    measure()
    return ()=>{
      observer.disconnect()
      window.removeEventListener('resize',schedule)
      window.removeEventListener('scroll',schedule,true)
      if (frame) window.cancelAnimationFrame(frame)
    }
  },[compact,total,syncRail])

  useEffect(()=>{syncRail()},[dock.visible,total,syncRail])

  useEffect(() => {
    onScrollStateChange((viewport.current?.scrollTop ?? 0) > 0)
  }, [onScrollStateChange])

  function moveRail() {
    const body=viewport.current,bar=rail.current
    if (!body || !bar) return
    if (expectedRailScroll.current!==null) {
      const expected=expectedRailScroll.current
      expectedRailScroll.current=null
      // This event came from synchronizing the table, not from a user's drag.
      // Feeding rounded scrollbar positions back would cancel smooth scrolling.
      if (Math.abs(bar.scrollLeft-expected)<=1) return
    }
    const range=bar.scrollWidth-bar.clientWidth
    const next=range>0 ? bar.scrollLeft/range*(body.scrollWidth-body.clientWidth) : 0
    if (Math.abs(body.scrollLeft-next)>1) body.scrollLeft=next
  }

  function changeWidth(index:number,value:number) {
    setWidths(before=>before.map((width,i)=>i===index ? bounded(index,value) : width))
  }

  return <div className={`zvpn-table-layout${resizing!==null ? ' zvpn-table-resizing' : ''}`}>
    <div ref={viewport} id="vpn-users-scrollport" className="zvpn-user-scrollport" style={{maxHeight:listMaxHeight}} onScroll={event => {
      syncRail()
      onScrollStateChange(event.currentTarget.scrollTop > 0)
    }}
      tabIndex={0} role="region" aria-label="VPN users scrollable table">
      <table ref={table} className="zvpn-users-grid" aria-label="VPN users" style={{width:total,minWidth:total}}>
        <colgroup>{widths.map((width,index)=><col key={index} style={{width}} />)}</colgroup>
        <thead><tr>{columns.map((column,index)=><th key={column.label} scope="col" style={{top:headerOffset}}>
          {index===0 ? selectAll : <>
            <span>{column.label}</span>
            <div className="zvpn-column-grip" role="separator" aria-orientation="vertical" tabIndex={0}
              aria-label={`Resize ${column.label} column`} aria-valuemin={column.min} aria-valuemax={900}
              aria-valuenow={widths[index]} aria-valuetext={`${widths[index]} pixels`}
              title="Drag to resize. Double-click to reset. Arrow keys also resize."
              data-active={resizing===index}
              onDoubleClick={()=>changeWidth(index,column.width)}
              onPointerDown={event=>{
                if (event.button!==0) return
                event.preventDefault()
                event.currentTarget.setPointerCapture(event.pointerId)
                drag.current={index,pointer:event.pointerId,start:event.clientX,width:widths[index]}
                setResizing(index)
              }}
              onPointerMove={event=>{
                const active=drag.current
                if (active && active.pointer===event.pointerId) changeWidth(active.index,active.width+event.clientX-active.start)
              }}
              onPointerUp={event=>{
                if (drag.current?.pointer!==event.pointerId) return
                drag.current=null;setResizing(null)
                if (event.currentTarget.hasPointerCapture(event.pointerId)) event.currentTarget.releasePointerCapture(event.pointerId)
              }}
              onPointerCancel={()=>{drag.current=null;setResizing(null)}}
              onLostPointerCapture={()=>{drag.current=null;setResizing(null)}}
              onKeyDown={event=>{
                if (!['ArrowLeft','ArrowRight','Home','End'].includes(event.key)) return
                event.preventDefault()
                const amount=event.shiftKey ? 40 : 10
                changeWidth(index,event.key==='Home' ? column.min : event.key==='End' ? 900
                  : widths[index]+(event.key==='ArrowRight' ? amount : -amount))
              }}
            ><span aria-hidden="true">⋮</span></div>
          </>}
        </th>)}</tr></thead>
        {children}
      </table>
    </div>
    {dock.visible && createPortal(<div className="zvpn-table-dock" style={{left:dock.left,width:dock.width,bottom:dock.bottom}}
      role="group" aria-label="User table column navigation">
      <div ref={rail} className="zvpn-column-scrollbar" onScroll={moveRail} tabIndex={0}
        role="region" aria-label="Horizontal column scrollbar" aria-controls="vpn-users-scrollport">
        <div style={{width:total,height:1}} />
      </div>
    </div>,document.body)}
  </div>
}
