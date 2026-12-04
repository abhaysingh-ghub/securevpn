import { AnimatedLoginLogo } from '../components/AnimatedLoginLogo'
import { ContributorsDialog } from '../components/ContributorsDialog'
import { useRef } from 'react'
import {
  Boxes,
  ChevronRight,
  CircleUserRound,
  FileClock,
  Gauge,
  HardDrive,
  LockKeyhole,
  Settings,
  UsersRound,
} from 'lucide-react'
import {
  useMutation,
  useQueryClient,
} from '@tanstack/react-query'
import {
  NavLink,
  Outlet,
  useNavigate,
} from 'react-router-dom'
import type {
  LucideIcon,
} from 'lucide-react'
import { ApiError } from '../api/http'
import { OperationalHeader } from '../components/OperationalHeader'
import { logout } from '../auth/api'
import { getAuthErrorMessage } from '../auth/errors'
import { authQueryKeys } from '../auth/queryKeys'
import { useCurrentUser } from '../auth/useCurrentUser'

type NavigationItem = {
  label: string
  path: string
  icon: LucideIcon
  enabled: boolean
  permission?: string
}

type NavigationGroup = {
  label?: string
  items: NavigationItem[]
}

const navigation: NavigationGroup[] = [
  {
    items: [
      {
        label: 'Dashboard',
        path: '/dashboard',
        icon: Gauge,
        enabled: true,
      },
    ],
  },
  {
    label: 'VPN MANAGEMENT',
    items: [
      {
        label: 'VPN USERS',
        path: '/vpn-users',
        icon: UsersRound,
        enabled: true,
        permission: 'vpn_user.view',
      },
      {
        label: 'Bulk Users Creation/Deletion',
        path: '/bulk-imports',
        icon: Boxes,
        enabled: true,
      },
    ],
  },
  {
    label: 'ACCESS & ACTIVITY',
    items: [
      {
        label: 'Logs',
        path: '/logs',
        icon: FileClock,
        enabled: false,
      },
    ],
  },
  {
    label: 'SYSTEM',
    items: [
      {
        label: 'Infrastructure',
        path: '/infrastructure',
        icon: HardDrive,
        enabled: true,
        permission: 'vpn_user.view',
      },
      {
        label: 'Administration',
        path: '/administration',
        icon: LockKeyhole,
        enabled: false,
      },
      {
        label: 'Settings',
        path: '/settings',
        icon: Settings,
        enabled: false,
      },
    ],
  },
]

export function AppShell() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const currentUser = useCurrentUser()
  const contributorsDialog = useRef<HTMLDialogElement>(null)

  const logoutMutation = useMutation({
    mutationFn: logout,

    onSuccess: () => {
      queryClient.removeQueries({
        queryKey: authQueryKeys.all,
      })

      navigate(
        '/login',
        { replace: true },
      )
    },

    onError: (error) => {
      if (
        error instanceof ApiError
        && error.status === 401
      ) {
        queryClient.removeQueries({
          queryKey: authQueryKeys.all,
        })

        navigate(
          '/login',
          { replace: true },
        )
      }
    },
  })

  const user = currentUser.data?.user

  if (!user) {
    return null
  }

  const primaryRole =
    user.roles[0] ?? 'Administrator'

  return (
    <div className="min-h-screen bg-base text-ink">
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-52 border-r border-edge bg-panel lg:flex lg:flex-col">
        <div className="flex h-20 items-center border-b border-edge px-4">
          <AnimatedLoginLogo compact />
        </div>

        <nav className="flex-1 overflow-y-auto px-2 py-6">
          <div className="space-y-7">
            {navigation.map(
              (group, groupIndex) => (
                <div key={group.label ?? groupIndex}>
                  {group.label && (
                    <p className="mb-2 px-3 font-mono text-[10px] font-medium uppercase tracking-[0.16em] text-mute">
                      {group.label}
                    </p>
                  )}

                  <div className="space-y-1">
                    {group.items.map(
                      (item) => (
                        <SidebarItem
                          key={item.path}
                          item={item}
                          permissions={user.permissions}
                        />
                      ),
                    )}
                  </div>
                </div>
              ),
            )}
          </div>
        </nav>

        <div className="px-2 pb-2">
          <ContributorsButton onClick={() => contributorsDialog.current?.showModal()} />
        </div>

        <div className="border-t border-edge p-2">
          <div className="rounded-md border border-edge bg-raise p-3">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-edge bg-base text-dim">
                <CircleUserRound
                  size={21}
                  aria-hidden="true"
                />
              </div>

              <div className="min-w-0">
                <p className="truncate font-mono text-sm font-medium text-ink">
                  {user.display_name}
                </p>

                <p className="mt-0.5 truncate font-mono text-[10px] uppercase tracking-[0.1em] text-mute">
                  {primaryRole}
                </p>
              </div>
            </div>
          </div>
        </div>
      </aside>

      <div className="lg:pl-52">
        <OperationalHeader
          displayName={user.display_name}
          primaryRole={primaryRole}
          logoutPending={logoutMutation.isPending}
          onLogout={() =>
            logoutMutation.mutate()
          }
        />

        <main className="min-h-[calc(100vh-5rem)] px-6 py-7 lg:px-8 lg:py-8">
          <div className="mx-auto w-full max-w-[1600px]">
            <div className="mb-4 lg:hidden">
              <ContributorsButton onClick={() => contributorsDialog.current?.showModal()} />
            </div>
            <Outlet />

            {logoutMutation.isError
              && !(
                logoutMutation.error
                  instanceof ApiError
                && logoutMutation.error.status
                  === 401
              ) && (
                <div
                  role="alert"
                  className="mt-6 rounded-md border border-danger/30 bg-danger/10 px-4 py-3 text-sm text-danger"
                >
                  {getAuthErrorMessage(
                    logoutMutation.error,
                  )}
                </div>
              )}
          </div>
        </main>
      </div>
      <ContributorsDialog dialogRef={contributorsDialog} />
    </div>
  )
}

function ContributorsButton({ onClick }: { onClick: () => void }) {
  return (
    <button type="button" aria-haspopup="dialog" aria-controls="vpn-contributors" onClick={onClick}
      className="flex h-11 w-full items-center gap-2 rounded-md border border-accent/20 bg-accent/10 px-3 text-left text-sm font-semibold text-accent transition hover:bg-accent/20 focus-visible:outline-2 focus-visible:outline-accent"
    >
      <UsersRound size={18} className="shrink-0" aria-hidden="true" />
      <span className="flex-1">Contributors</span>
      <ChevronRight size={14} className="shrink-0 opacity-60" aria-hidden="true" />
    </button>
  )
}

function SidebarItem({
  item,
  permissions,
}: {
  item: NavigationItem
  permissions: string[]
}) {
  const Icon = item.icon

  const hasPermission =
    item.permission === undefined
    || permissions.includes(
      item.permission,
    )

  const enabled =
    item.enabled
    && hasPermission

  if (!enabled) {
    return (
      <div
        aria-disabled="true"
        title={
          item.enabled && !hasPermission
            ? 'You do not have permission to access this module'
            : 'Module will be enabled when its functional page is connected'
        }
        className="flex h-11 cursor-not-allowed items-center gap-2 rounded-md px-3 text-sm font-medium text-mute/60"
      >
        <Icon
          size={18}
          aria-hidden="true"
        />

        <span className="min-w-0 flex-1 whitespace-nowrap">
          {item.label}
        </span>

        <ChevronRight
          size={14}
          className="opacity-30"
          aria-hidden="true"
        />
      </div>
    )
  }

  return (
    <NavLink
      to={item.path}
      className={({ isActive }) =>
        [
          item.path === '/bulk-imports' ? 'flex min-h-11 items-center gap-2 rounded-md px-3 py-3 text-sm font-medium transition' : 'flex h-11 items-center gap-2 rounded-md px-3 text-sm font-medium transition',
          isActive
            ? 'bg-accent/10 text-accent shadow-[inset_2px_0_0_var(--color-accent)]'
            : 'text-dim hover:bg-raise hover:text-ink',
        ].join(' ')
      }
    >
      <Icon
        size={18}
        className="shrink-0"
        aria-hidden="true"
      />

      <span className={item.path === '/bulk-imports' ? 'min-w-0 flex-1 whitespace-normal text-xs leading-5' : 'min-w-0 flex-1 whitespace-nowrap'}>
        {item.label}
      </span>

      <ChevronRight
        size={14}
        className="shrink-0 opacity-60"
        aria-hidden="true"
      />
    </NavLink>
  )
}
