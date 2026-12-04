export type AccessExpiryDraft = { enabled: boolean; local: string; quarterly?: boolean }

export function istLocal(timestamp: number): string {
  return new Date(timestamp + 330 * 60_000).toISOString().slice(0, 16)
}

// Calendar months preserve the IST wall time, clamping dates such as 31 August to 30 November.
export function nextQuarterLocal(local: string): string {
  const [date, time] = local.split('T')
  const [year, month, day] = date.split('-').map(Number)
  const target = new Date(Date.UTC(year, month - 1 + 3, 1))
  const lastDay = new Date(Date.UTC(target.getUTCFullYear(), target.getUTCMonth() + 1, 0)).getUTCDate()
  target.setUTCDate(Math.min(day, lastDay))
  return target.toISOString().slice(0, 10) + 'T' + time
}

export function expiryExactLabel(local: string): string {
  const stamp = new Date(local + ':00+05:30')
  const date = new Intl.DateTimeFormat('en-GB', {timeZone:'Asia/Kolkata',day:'2-digit',month:'2-digit',year:'numeric'}).format(stamp)
  const weekday = new Intl.DateTimeFormat('en-GB', {timeZone:'Asia/Kolkata',weekday:'long'}).format(stamp)
  const time = new Intl.DateTimeFormat('en-US', {timeZone:'Asia/Kolkata',hour:'2-digit',minute:'2-digit',hour12:true}).format(stamp)
  return `${date} (${weekday}, ${time} IST)`
}

export function extensionValue(draft: AccessExpiryDraft, previous: string | null): string {
  const result = expiryValue({...draft, enabled:true})!
  if (previous && Date.parse(result) <= Date.parse(previous)) throw new Error('Choose a date and time later than the current access expiry.')
  return result
}

export function expiryDraft(expiresAt: string | null = null, quarterly = false): AccessExpiryDraft {
  return { enabled: Boolean(expiresAt), quarterly:Boolean(expiresAt && quarterly), local: istLocal(expiresAt ? Date.parse(expiresAt) : Date.now() + 3600_000) }
}

export function expiryValue(draft: AccessExpiryDraft): string | null {
  if (!draft.enabled) return null
  const stamp = Date.parse(draft.local + ':00+05:30')
  if (!Number.isFinite(stamp) || istLocal(stamp) !== draft.local || stamp <= Date.now()) {
    throw new Error('Choose a valid future access expiry date and time in IST.')
  }
  return new Date(stamp).toISOString()
}

export function expiryRemaining(milliseconds: number): string {
  let seconds = Math.max(0, Math.ceil(milliseconds / 1000))
  const days = Math.floor(seconds / 86400); seconds %= 86400
  const hours = Math.floor(seconds / 3600); seconds %= 3600
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(days)} Days : ${pad(hours)} Hours : ${pad(Math.floor(seconds / 60))} Min : ${pad(seconds % 60)} Sec left`
}

export function expiryIstLabel(value: string): string {
  return new Intl.DateTimeFormat('en-IN', { timeZone: 'Asia/Kolkata', year: 'numeric', month: 'short',
    day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: true }).format(new Date(value)).replace(/\b(?:am|pm)\b/gi, marker => marker.toUpperCase()) + ' IST'
}

export function expiryFullIstLabel(value: string): string {
  const stamp = new Date(value)
  const date = new Intl.DateTimeFormat('en-GB', {timeZone:'Asia/Kolkata',day:'2-digit',month:'long',year:'numeric'}).format(stamp)
  const day = new Intl.DateTimeFormat('en-GB', {timeZone:'Asia/Kolkata',weekday:'long'}).format(stamp)
  const time = new Intl.DateTimeFormat('en-US', {timeZone:'Asia/Kolkata',hour:'2-digit',minute:'2-digit',hour12:true}).format(stamp)
  return `${date} (${day}), ${time} IST`
}
