import type { UserPolicy } from '../api/userActions'
import { rulesForClientNetworks } from '../api/networkPolicyRules'

function ipv4Number(address: string) {
  return address.split('.').reduce((value, octet) => value * 256 + Number(octet), 0)
}

function ipv4Mask(prefix: number) {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
}

function containsRoute(parent: string, child: string) {
  const [parentIp, parentPrefix] = parent.split('/')
  const [childIp, childPrefix] = child.split('/')
  const prefix = Number(parentPrefix)
  return prefix <= Number(childPrefix) && ((ipv4Number(childIp) & ipv4Mask(prefix)) >>> 0) === ipv4Number(parentIp)
}

function isInternalSubnet(route: string) {
  return route !== '10.0.0.0/16' && containsRoute('10.0.0.0/16', route)
}

export function parsePolicyClientRoutes(text: string): string[] {
  const routes = [...new Set(text.split(/[\s,]+/).filter(Boolean))]
  if (!routes.length || routes.length > 64) throw new Error('Enter 1–64 IPv4 client access networks.')
  return routes.map(route => {
    const [address, prefixText, extra] = route.split('/')
    const octets = address.split('.')
    if (extra !== undefined || octets.length !== 4 || octets.some(o => !/^(0|[1-9][0-9]{0,2})$/.test(o) || Number(o) > 255)
      || (prefixText !== undefined && (!/^[0-9]{1,2}$/.test(prefixText) || Number(prefixText) > 32))) {
      throw new Error(`Invalid client access network: ${route}. Enter an IPv4 address or network CIDR, not a URL.`)
    }
    const prefix = prefixText === undefined ? 32 : Number(prefixText)
    const ip = ipv4Number(address)
    const network = (ip & ipv4Mask(prefix)) >>> 0
    const canonical = [24,16,8,0].map(shift => (network >>> shift) & 255).join('.') + '/' + prefix
    if (network !== ip) throw new Error(`${route} belongs to ${canonical}; the server would save it as ${canonical}. Enter the intended canonical network (for example, 10.0.44.0/24 for the 10.0.44.x LAN).`)
    return canonical
  })
}

export function policySavePayload(policy: UserPolicy, routes: string): UserPolicy {
  const networks = [...new Set(parsePolicyClientRoutes(routes))]
  if (policy.tunnel_mode !== 'split') return { ...policy, client_allowed_ips: networks }

  const internalAllows = policy.rules
    .filter(rule => rule.enabled && rule.action === 'allow' && rule.destination_value.trim().startsWith('10.0.'))
    .map(rule => parsePolicyClientRoutes(rule.destination_value)[0])
    .filter(isInternalSubnet)
  // A saved route can have a narrow rule or no rule. Route edits alone should not widen it later.
  const ruleDefaults = networks.filter(network => !isInternalSubnet(network) ||
    (!policy.client_allowed_ips.includes(network) && !internalAllows.some(allow => containsRoute(allow, network))))
  const rules = rulesForClientNetworks(policy.tunnel_mode, ruleDefaults, policy.rules)
  const clientRoutes = [...networks]
  for (const network of internalAllows) {
    if (!clientRoutes.some(route => containsRoute(route, network))) clientRoutes.push(network)
  }
  if (clientRoutes.length > 64) throw new Error('This policy would exceed 64 IPv4 client access networks after adding routes for its Allow rules.')
  return { ...policy, client_allowed_ips: clientRoutes, rules }
}
