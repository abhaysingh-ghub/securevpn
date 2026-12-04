import type { ConnectionStatus } from './connectionStatus'

export function countConnections(connections: ReadonlyMap<string, ConnectionStatus>) {
  const counts = { active: 0, disconnected: 0, unknown: 0 }
  for (const status of connections.values()) {
    if (status === 'Active') counts.active++
    else if (status === 'Disconnected') counts.disconnected++
    else counts.unknown++
  }
  return counts
}
