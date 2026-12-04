import { AnimatedLoginLogo } from '../components/AnimatedLoginLogo'
import { zodResolver } from '@hookform/resolvers/zod'
import {
  Eye,
  EyeOff,
  LoaderCircle,
} from 'lucide-react'
import {
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'
import {
  useEffect,
  useState,
} from 'react'
import { useForm } from 'react-hook-form'
import {
  Navigate,
  useNavigate,
} from 'react-router-dom'
import { getSystemHealth } from '../api/health'
import { ApiError } from '../api/http'
import { login } from '../auth/api'
import { getAuthErrorMessage } from '../auth/errors'
import { authQueryKeys } from '../auth/queryKeys'
import { useCurrentUser } from '../auth/useCurrentUser'
import { CyberNetworkBackground } from '../components/CyberNetworkBackground'
import { LoginOrbit } from '../components/LoginOrbit'
import {
  loginSchema,
  type LoginFormValues,
} from '../schemas/auth'

/** Boot readout plays once per browser session, not on every sign-out. */
const BOOT_SEEN_KEY = 'zvpn-boot-played'

const BOOT_DELAYS_MS = [0, 420, 780, 1140]
const BOOT_HIDE_MS = 1650
const BOOT_CLEAR_MS = 2000

export function LoginPage() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const currentUser = useCurrentUser()

  const [showPassword, setShowPassword] =
    useState(false)

  const [bootLines, setBootLines] =
    useState(() =>
      shouldPlayBoot()
        ? 0
        : BOOT_DELAYS_MS.length,
    )

  const [bootHiding, setBootHiding] =
    useState(
      () => !shouldPlayBoot(),
    )

  const [bootFinished, setBootFinished] =
    useState(
      () => !shouldPlayBoot(),
    )

  useEffect(() => {
    if (!shouldPlayBoot()) {
      return
    }

    try {
      window.sessionStorage.setItem(
        BOOT_SEEN_KEY,
        '1',
      )
    } catch {
      // Private mode: the readout simply plays again next time.
    }

    const timers = [
      ...BOOT_DELAYS_MS.map(
        (delay, index) =>
          window.setTimeout(
            () => setBootLines(index + 1),
            delay,
          ),
      ),

      window.setTimeout(
        () => setBootHiding(true),
        BOOT_HIDE_MS,
      ),

      window.setTimeout(
        () => setBootFinished(true),
        BOOT_CLEAR_MS,
      ),
    ]

    return () => {
      timers.forEach(window.clearTimeout)
    }
  }, [])

  const systemHealth = useQuery({
    queryKey: [
      'system',
      'health',
      'ready',
    ],
    queryFn: getSystemHealth,
    retry: false,
    refetchInterval: 30_000,
    refetchOnWindowFocus: true,
  })

  const systemOnline =
    systemHealth.data?.status === 'ready'
    && systemHealth.data.database?.connected === true

  const systemStatusText =
    systemOnline
      ? 'SYSTEM ONLINE'
      : systemHealth.isError
        ? 'SYSTEM OFFLINE'
        : 'CHECKING SYSTEM'

  const form = useForm<LoginFormValues>({
    resolver: zodResolver(loginSchema),
    defaultValues: {
      username: '',
      password: '',
    },
  })

  const loginMutation = useMutation({
    mutationFn: login,

    onSuccess: (response) => {
      queryClient.setQueryData(
        authQueryKeys.currentUser,
        response,
      )

      if (response.user.must_change_password) {
        navigate(
          '/password-change',
          { replace: true },
        )

        return
      }

      navigate(
        '/dashboard',
        { replace: true },
      )
    },
  })

  if (currentUser.data?.authenticated) {
    return (
      <Navigate
        to={
          currentUser.data.user.must_change_password
            ? '/password-change'
            : '/dashboard'
        }
        replace
      />
    )
  }

  const submit = form.handleSubmit(
    (values) => {
      loginMutation.reset()
      loginMutation.mutate(values)
    },
  )

  const errorMessage =
    loginMutation.isError
      ? getAuthErrorMessage(
          loginMutation.error,
        )
      : null

  const apiMark =
    systemHealth.isPending
      ? 'pending'
      : systemOnline
        ? 'ok'
        : 'fail'

  const sessionMark =
    currentUser.isPending
      ? 'pending'
      : 'ok'

  const boot = [
    {
      text: 'INITIALIZING ZEROHACK VPN CONSOLE',
      mark: null,
    },
    {
      text: 'Checking existing session',
      mark: sessionMark,
    },
    {
      text: 'Contacting management API',
      mark: apiMark,
    },
    {
      text: 'Loading peer policy modules',
      mark: 'ok' as const,
    },
  ]

  return (
    <main className="relative min-h-screen overflow-hidden bg-base">
      <CyberNetworkBackground />
      <LoginOrbit rejected={loginMutation.error instanceof ApiError && loginMutation.error.status === 401} />

      <section className="relative z-10 flex min-h-screen flex-col items-center justify-center px-6 py-10">
        {!bootFinished && (
          <div
            className={[
              'vx-boot',
              bootHiding ? 'vx-boot-out' : '',
            ].join(' ')}
            aria-hidden="true"
          >
            {boot
              .slice(0, bootLines)
              .map((line) => (
                <div
                  key={line.text}
                  className="vx-boot-line"
                >
                  {line.text}

                  {line.mark && (
                    <>
                      {' ... '}

                      <span
                        className={
                          line.mark === 'ok'
                            ? 'text-online'
                            : line.mark === 'fail'
                              ? 'text-danger'
                              : 'text-mute'
                        }
                      >
                        {line.mark === 'ok'
                          ? 'OK'
                          : line.mark === 'fail'
                            ? 'FAIL'
                            : 'WAIT'}
                      </span>
                    </>
                  )}
                </div>
              ))}
          </div>
        )}

        {bootFinished && (
          <div className="vx-card vx-card-in w-[560px] max-w-[90vw]">
            <AnimatedLoginLogo />

            <div className="vx-panel mx-auto w-[380px] max-w-full rounded-lg border border-edge px-6 py-7">
              <form
                onSubmit={submit}
                noValidate
              >
                <div className="mb-4">
                  <label
                    htmlFor="username"
                    className="mb-1.5 block font-mono text-[10px] uppercase tracking-[0.1em] text-mute"
                  >
                    Username
                  </label>

                  <input
                    id="username"
                    type="text"
                    autoComplete="username"
                    autoCapitalize="none"
                    spellCheck={false}
                    autoFocus
                    disabled={loginMutation.isPending}
                    {...form.register('username')}
                    className="vx-login-input w-full rounded-[5px] border border-edge px-3 py-2.5 font-mono text-[13px] text-ink outline-none transition placeholder:text-mute/60 focus:border-action focus:shadow-[0_0_0_3px_rgba(0,119,255,0.15)] disabled:cursor-not-allowed disabled:opacity-60"
                    placeholder="admin"
                  />

                  {form.formState.errors.username && (
                    <p className="mt-2 font-mono text-[11px] text-danger">
                      {
                        form.formState.errors
                          .username.message
                      }
                    </p>
                  )}
                </div>

                <div className="mb-4">
                  <label
                    htmlFor="password"
                    className="mb-1.5 block font-mono text-[10px] uppercase tracking-[0.1em] text-mute"
                  >
                    Password
                  </label>

                  <div className="relative">
                    <input
                      id="password"
                      type={
                        showPassword
                          ? 'text'
                          : 'password'
                      }
                      autoComplete="current-password"
                      disabled={loginMutation.isPending}
                      {...form.register('password')}
                      className="vx-login-input w-full rounded-[5px] border border-edge py-2.5 pl-3 pr-11 font-mono text-[13px] text-ink outline-none transition focus:border-action focus:shadow-[0_0_0_3px_rgba(0,119,255,0.15)] disabled:cursor-not-allowed disabled:opacity-60"
                    />

                    <button
                      type="button"
                      disabled={loginMutation.isPending}
                      onClick={() =>
                        setShowPassword(
                          (current) => !current,
                        )
                      }
                      className="absolute right-1.5 top-1/2 flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded text-mute transition hover:bg-raise hover:text-accent disabled:cursor-not-allowed"
                      aria-label={
                        showPassword
                          ? 'Hide password'
                          : 'Show password'
                      }
                    >
                      {showPassword ? (
                        <EyeOff
                          size={16}
                          aria-hidden="true"
                        />
                      ) : (
                        <Eye
                          size={16}
                          aria-hidden="true"
                        />
                      )}
                    </button>
                  </div>

                  {form.formState.errors.password && (
                    <p className="mt-2 font-mono text-[11px] text-danger">
                      {
                        form.formState.errors
                          .password.message
                      }
                    </p>
                  )}
                </div>

                <button
                  type="submit"
                  disabled={loginMutation.isPending}
                  className="vx-submit flex w-full items-center justify-center gap-2 rounded-[5px] bg-action py-3 font-mono text-[12px] font-bold uppercase tracking-[0.05em] text-white transition hover:bg-accent hover:text-base disabled:cursor-default disabled:opacity-60"
                >
                  {loginMutation.isPending ? (
                    <>
                      <LoaderCircle
                        size={15}
                        className="animate-spin"
                        aria-hidden="true"
                      />
                      Verifying...
                    </>
                  ) : (
                    'Sign In'
                  )}
                </button>

                <div
                  role="alert"
                  className={[
                    'mt-3 min-h-[14px] text-center font-mono text-[11px] text-danger',
                    errorMessage ? 'vx-shake' : '',
                  ].join(' ')}
                  key={
                    loginMutation.failureCount
                  }
                >
                  {errorMessage}
                </div>
              </form>
            </div>

            <div className="mt-4 text-center font-mono text-[9px] tracking-[0.08em] text-mute">
              <span
                aria-hidden="true"
                className={[
                  'vx-dot mr-1.5 inline-block h-[5px] w-[5px] rounded-full align-middle',
                  systemOnline
                    ? 'vx-dot-live bg-online text-online'
                    : systemHealth.isError
                      ? 'bg-danger text-danger'
                      : 'bg-warn text-warn',
                ].join(' ')}
              />

              {systemStatusText}
            </div>
          </div>
        )}
      </section>
    </main>
  )
}

function shouldPlayBoot() {
  if (typeof window === 'undefined') {
    return false
  }

  if (
    window.matchMedia(
      '(prefers-reduced-motion: reduce)',
    ).matches
  ) {
    return false
  }

  try {
    return (
      window.sessionStorage.getItem(
        BOOT_SEEN_KEY,
      ) === null
    )
  } catch {
    return true
  }
}
