import { useId } from 'react'
import type { VpnConnection } from '../api/userActions'

export function VpnConnectionPicker({ value, endpoint, savedConnection, onChange, disabled }: {
  value: VpnConnection | null; endpoint?: string; savedConnection?: VpnConnection;
  onChange: (value: VpnConnection) => void; disabled?: boolean;
}) {
  const id = useId()
  return <div className="rounded-md border border-accent/30 bg-accent/5 px-3 py-2 md:col-span-2">
    <fieldset disabled={disabled} aria-describedby={`${id}-endpoint`}>
      <legend className="text-sm font-semibold">VPN Connection</legend>
      {savedConnection && <p className="mt-1 text-xs text-dim">Saved connection: {savedConnection === 'airtel' ? 'Airtel' : 'Failover'}</p>}
      <div className="mt-1 flex flex-wrap gap-x-5 gap-y-1 text-sm">
        <label className="inline-flex items-center gap-2"><input type="radio" name={id} checked={value === 'airtel'} onChange={() => onChange('airtel')} className="h-4 w-4 shrink-0 accent-action" />Airtel Connection</label>
        <label className="inline-flex items-center gap-2"><input type="radio" name={id} checked={value === 'failover'} onChange={() => onChange('failover')} className="h-4 w-4 shrink-0 accent-action" />Failover Connection (Including Airtel + Spectra IPs)</label>
      </div>
      <p id={`${id}-endpoint`} aria-live="polite" className="mt-2 text-xs text-dim">
        {endpoint ? <span className="font-mono">Endpoint = {endpoint}</span> : 'Choose an option only when you want to change the connection.'}
      </p>
    </fieldset>
  </div>
}
