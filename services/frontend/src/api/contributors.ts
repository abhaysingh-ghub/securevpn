import { apiRequest } from './http'

export type Contributor = { id: string; name: string; initials: string }
export const contributorsKey = ['contributors'] as const
export function getContributors() {
  return apiRequest<{ items: Contributor[] }>('/api/v1/contributors')
}
export function addContributor(name: string) {
  return apiRequest<Contributor>('/api/v1/contributors', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name }),
  })
}
export function removeContributors(ids: string[]) {
  return apiRequest<{ removed: number }>('/api/v1/contributors/remove', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ids }),
  })
}
