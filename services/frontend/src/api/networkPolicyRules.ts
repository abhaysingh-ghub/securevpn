import type { PolicyRule, UserPolicy } from './userActions'

function canonicalNetwork(route: string): string {
  const [address, prefixText = '32'] = route.split('/')
  const prefix = Number(prefixText)
  const ip = address.split('.').reduce((value, octet) => value * 256 + Number(octet), 0)
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  const network = (ip & mask) >>> 0
  return [24, 16, 8, 0].map(shift => (network >>> shift) & 255).join('.') + '/' + prefix
}

// Routes have already passed the creation/editor IPv4 validation. Preserve all
// existing rules and their ordering; never turn restricted-full's /0 into Allow.
export function rulesForClientNetworks(mode: UserPolicy['tunnel_mode'], routes: string[], existing: PolicyRule[]): PolicyRule[] {
  const rules = [...existing]
  if (mode !== 'split') return rules
  const networks = [...new Set(routes.map(canonicalNetwork))]
  if (networks.includes('0.0.0.0/0')) throw new Error('Use a full-tunnel policy for the default route.')
  const priorities = new Set(rules.map(rule => rule.priority))
  for (const network of networks) {
    if (rules.some(rule => rule.enabled && rule.action === 'allow' && rule.protocol === 'any'
      && rule.port_start === null && rule.port_end === null && canonicalNetwork(rule.destination_value) === network)) continue
    if (rules.length >= 256) throw new Error('The policy would exceed 256 rules. Review the existing rules before saving.')
    let priority = 1
    // Append after existing rules so explicit custom DROP rules keep precedence.
    if (priorities.size) priority = Math.max(...priorities) + 1
    if (priority > 1000000) throw new Error('No append priority is available. Review existing rule priorities before saving.')
    priorities.add(priority)
    rules.push({ priority, destination_type: 'cidr', destination_value: network,
      protocol: 'any', port_start: null, port_end: null, action: 'allow', enabled: true })
  }
  return rules
}
