import { useId, useState } from 'react'
import type { AccessExpiryDraft } from '../api/accessExpiry'
import { expiryExactLabel, istLocal, nextQuarterLocal } from '../api/accessExpiry'

export function AccessExpiryPicker({ value, onChange, disabled = false, embedded = false, extension = false }: {
  value: AccessExpiryDraft; onChange: (draft: AccessExpiryDraft) => void; disabled?: boolean; embedded?: boolean; extension?: boolean
}) {
  const id = useId()
  const [extendSelected, setExtendSelected] = useState(false)
  const [quarterBase, setQuarterBase] = useState<string|null>(null)
  const [customLocal, setCustomLocal] = useState<string|null>(null)
  const extending = extension || (extendSelected && value.enabled)
  const quarterSelected = Boolean(value.enabled && value.quarterly)
  const [date, time] = value.local.split('T')
  const [year, month, day] = date.split('-').map(Number)
  const [hour, minute] = time.split(':').map(Number)
  const currentYear = new Date(Date.now() + 19800_000).getUTCFullYear()
  const years = Array.from({ length: Math.max(currentYear + 100, year) - Math.min(currentYear, year) + 1 }, (_, i) => Math.min(currentYear, year) + i)
  const pad = (n: number) => String(n).padStart(2, '0')
  function change(parts: { year?: number; month?: number; day?: number; hour?: number; minute?: number }) {
    setQuarterBase(null)
    const y = parts.year ?? year, m = parts.month ?? month
    const d = Math.min(parts.day ?? day, new Date(Date.UTC(y, m, 0)).getUTCDate())
    onChange({ ...value, quarterly:false, local: `${y}-${pad(m)}-${pad(d)}T${pad(parts.hour ?? hour)}:${pad(parts.minute ?? minute)}` })
  }
  function selectQuarter(checked: boolean) {
    if (checked) {
      const base = istLocal(Date.now())
      setCustomLocal(value.local)
      setQuarterBase(base)
      onChange({ enabled: true, quarterly: true, local: nextQuarterLocal(base) })
    } else {
      setQuarterBase(null)
      onChange({ ...value, quarterly: false, local: customLocal ?? value.local, enabled: true })
    }
  }
  const select = 'mt-1 w-auto min-w-[4.5rem] rounded-md border border-edge bg-base px-3 py-2 text-sm text-ink disabled:opacity-50'
  const expiryControls = <>
    {quarterSelected && <div className="space-y-1 text-xs text-dim" role="status">
      {quarterBase && <p>From: {expiryExactLabel(quarterBase)}</p>}
      <p className="text-accent">{extending ? 'Next quarter' : 'Quarter access until'}: {expiryExactLabel(value.local)}</p>
      <p>Reminder email: 10:00 AM IST daily, starting 14 days before expiry.</p>
    </div>}
    {value.enabled && <>
      <div className="flex flex-wrap items-start gap-3">
        <label className="flex flex-col text-sm">Year<select className={select} value={year} onChange={e => change({ year: +e.target.value })}>{years.map(y => <option key={y}>{y}</option>)}</select></label>
        <label className="flex flex-col text-sm">Month<select className={select} value={month} onChange={e => change({ month: +e.target.value })}>{Array.from({ length: 12 }, (_, i) => <option key={i} value={i + 1}>{new Intl.DateTimeFormat('en', { month: 'long', timeZone: 'UTC' }).format(Date.UTC(2026, i, 1))}</option>)}</select></label>
        <label className="flex flex-col text-sm">Date<select className={select} value={day} onChange={e => change({ day: +e.target.value })}>{Array.from({ length: new Date(Date.UTC(year, month, 0)).getUTCDate() }, (_, i) => <option key={i} value={i + 1}>{pad(i + 1)}</option>)}</select></label>
        <label className="flex flex-col text-sm">Hour<select className={select} value={hour % 12 || 12} onChange={e => change({ hour: (+e.target.value % 12) + (hour >= 12 ? 12 : 0) })}>{Array.from({ length: 12 }, (_, i) => <option key={i} value={i + 1}>{pad(i + 1)}</option>)}</select></label>
        <label className="flex flex-col text-sm">Minute<select className={select} value={minute} onChange={e => change({ minute: +e.target.value })}>{Array.from({ length: 60 }, (_, i) => <option key={i} value={i}>{pad(i)}</option>)}</select></label>
        <label className="flex flex-col text-sm">AM / PM<select className={select} value={hour >= 12 ? 'PM' : 'AM'} onChange={e => change({ hour: hour % 12 + (e.target.value === 'PM' ? 12 : 0) })}><option>AM</option><option>PM</option></select></label>
      </div>
      <p className="text-xs text-dim">Time zone: IST (UTC+05:30). After expiry, use Enable to restore access manually.</p>
    </>}
  </>
  return <fieldset disabled={disabled} className={embedded ? 'space-y-3' : 'space-y-3 border-t border-edge pt-4'}>
    {!extension && <label htmlFor={id} className="flex items-center gap-2 text-sm font-semibold text-ink">
      <input id={id} type="checkbox" checked={value.enabled && !extending} onChange={e => {setExtendSelected(false);setQuarterBase(null);onChange({ ...value, quarterly:false, enabled: e.target.checked })}} className="h-4 w-4 accent-action" />
      Set Access Expiry <span className="font-normal text-warn">(Optional)</span>
    </label>}
    {!extension && value.enabled && !extending && <label className="ml-6 flex items-center gap-2 text-xs text-dim">
      <input type="checkbox" checked={quarterSelected} onChange={e=>selectQuarter(e.target.checked)} className="h-3.5 w-3.5 accent-action" />
      Quarter Access
    </label>}
    {!extension && value.enabled && !extending && <div className="ml-6 space-y-3">{expiryControls}</div>}
    {!extension && <label className="flex items-center gap-2 text-sm font-semibold text-ink">
      <input type="checkbox" checked={extending} onChange={e=>{setExtendSelected(e.target.checked);setQuarterBase(null);onChange({...value,quarterly:false,enabled:e.target.checked})}} className="h-4 w-4 accent-action" />
      Extend VPN Access <span className="font-normal text-warn">(Optional)</span>
    </label>}
    {extending && <label className="ml-6 flex items-center gap-2 text-xs text-dim">
      <input type="checkbox" checked={quarterSelected} onChange={e=>selectQuarter(e.target.checked)} className="h-3.5 w-3.5 accent-action" />
      Next Quarter Extend
    </label>}
    {extending && value.enabled && <div className="ml-6 space-y-3">{expiryControls}</div>}
  </fieldset>
}
