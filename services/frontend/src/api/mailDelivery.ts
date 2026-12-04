import { apiRequest } from './http'
import { configurationDownloadBlocker } from './configDownload'
import type { VpnUserListItem } from './vpnUsers'

export type MailCapability = { enabled: boolean; sender: string; max_users: number }
export type MailJob = { id: string; vpn_user_id: string; status: 'waiting_provisioning' | 'queued' | 'sending' | 'accepted' | 'failed' | 'needs_review' | 'cancelled'; detail: string | null; recipient: string }
export const mailIsTerminal = (job: MailJob) => ['accepted', 'failed', 'needs_review','cancelled'].includes(job.status)
export const getMailCapability = () => apiRequest<MailCapability>('/api/v1/vpn-users/mail/capability')
export const getMailJob = (id: string) => apiRequest<MailJob>(`/api/v1/vpn-users/mail/jobs/${encodeURIComponent(id)}`)
export const queueMail = (userIds: string[], key: string) => apiRequest<{ job_ids: string[] }>('/api/v1/vpn-users/mail/send', {
  method: 'POST', headers: { 'Content-Type': 'application/json', 'Idempotency-Key': key }, body: JSON.stringify({ user_ids: userIds }),
})

export function mailBlocker(permissions: readonly string[], users: readonly VpnUserListItem[], busy: boolean, capability?: MailCapability): string | null {
  if (busy) return 'A user operation is in progress.'
  if (!capability?.enabled) return 'Mail delivery is unavailable.'
  if (!users.length || users.length > capability.max_users) return `Select 1–${capability.max_users} users.`
  for (const user of users) {
    if (!user.email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(user.email)) return `${user.username} needs a valid email address.`
    const reason = configurationDownloadBlocker(permissions, [user], 1, false)
    if (reason) return `${user.username}: ${reason.replace('downloaded', 'delivered')}`
  }
  return null
}
