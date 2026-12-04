import { useQuery } from '@tanstack/react-query'
import { getCurrentUser } from './api'
import { authQueryKeys } from './queryKeys'

export function useCurrentUser() {
  return useQuery({
    queryKey: authQueryKeys.currentUser,
    queryFn: getCurrentUser,
    retry: false,
  })
}
