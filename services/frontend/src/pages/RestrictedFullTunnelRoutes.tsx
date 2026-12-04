import type { PolicyRule } from '../api/userActions'
import { parsePolicyClientRoutes } from './policySaveValidation'

export function allowedDestinations(rules: PolicyRule[]) {
  const destinations = new Set<string>()
  for (const rule of rules) {
    if (!rule.enabled || rule.action !== 'allow') continue
    const value = rule.destination_value.trim()
    if (!value || /[\s,]/.test(value) || (rule.destination_type === 'ip' && value.includes('/'))) continue
    try {
      destinations.add(parsePolicyClientRoutes(value)[0])
    } catch { /* Keep incomplete or invalid destinations out of the summary. */ }
  }
  return [...destinations]
}

export function RestrictedFullTunnelRoutes({ rules }: { rules: PolicyRule[] }) {
  const destinations = allowedDestinations(rules)

  return <dl className="grid gap-4 rounded-lg border border-accent/30 bg-accent/5 px-4 py-3 text-sm md:grid-cols-2 md:gap-0">
    <div className="space-y-2 md:pr-4">
      <dt className="font-semibold text-ink">Client Routes</dt>
      <dd className="font-mono text-ink">0.0.0.0/0</dd>
      <dd className="text-dim">Routes all IPv4 traffic into the VPN.</dd>
    </div>
    <div className="space-y-2 border-t border-edge pt-3 md:border-l md:border-t-0 md:pl-4 md:pt-0">
      <dt className="font-semibold text-ink">Allowed Destinations</dt>
      <dd>
        {destinations.length ? <ul className="space-y-1 font-mono text-ink">
          {destinations.map(destination => <li key={destination}>{destination}</li>)}
        </ul> : <span className="text-dim">No enabled Allow destinations.</span>}
      </dd>
    </div>
  </dl>
}
