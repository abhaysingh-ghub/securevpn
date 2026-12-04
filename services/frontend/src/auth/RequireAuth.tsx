import type { ReactNode } from 'react'
import { Navigate } from 'react-router-dom'
import { ApiError } from '../api/http'
import { AuthLoadingScreen } from '../components/AuthLoadingScreen'
import { useCurrentUser } from './useCurrentUser'

type RequireAuthProps = {
  children: ReactNode
  requirePasswordChange?: boolean
}

export function RequireAuth({
  children,
  requirePasswordChange = false,
}: RequireAuthProps) {
  const currentUser = useCurrentUser()

  if (currentUser.isPending) {
    return <AuthLoadingScreen />
  }

  if (
    currentUser.error instanceof ApiError
    && currentUser.error.status === 401
  ) {
    return (
      <Navigate
        to="/login"
        replace
      />
    )
  }

  if (currentUser.isError || !currentUser.data) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-raise px-6">
        <section className="max-w-lg rounded-lg border border-danger/30 bg-panel p-8 vx-surface">
          <h1 className="text-xl font-semibold text-ink">
            Unable to validate session
          </h1>

          <p className="mt-3 text-sm leading-6 text-dim">
            ZeroHackVPN could not validate the current administrator session.
          </p>
        </section>
      </main>
    )
  }

  const user = currentUser.data.user

  if (
    requirePasswordChange
    && !user.must_change_password
  ) {
    return (
      <Navigate
        to="/dashboard"
        replace
      />
    )
  }

  if (
    !requirePasswordChange
    && user.must_change_password
  ) {
    return (
      <Navigate
        to="/password-change"
        replace
      />
    )
  }

  return children
}
