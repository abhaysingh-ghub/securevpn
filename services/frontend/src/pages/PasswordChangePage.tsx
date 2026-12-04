import { zodResolver } from '@hookform/resolvers/zod'
import {
  Eye,
  EyeOff,
  KeyRound,
  LoaderCircle,
  ShieldCheck,
} from 'lucide-react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { useNavigate } from 'react-router-dom'
import {
  changePassword,
  getCurrentUser,
} from '../auth/api'
import { getAuthErrorMessage } from '../auth/errors'
import { authQueryKeys } from '../auth/queryKeys'
import {
  passwordChangeSchema,
  type PasswordChangeFormValues,
} from '../schemas/auth'

export function PasswordChangePage() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()

  const [showCurrent, setShowCurrent] =
    useState(false)

  const [showNew, setShowNew] =
    useState(false)

  const form =
    useForm<PasswordChangeFormValues>({
      resolver: zodResolver(
        passwordChangeSchema,
      ),
      defaultValues: {
        current_password: '',
        new_password: '',
        confirm_password: '',
      },
    })

  const mutation = useMutation({
    mutationFn: async (
      values: PasswordChangeFormValues,
    ) => {
      await changePassword({
        current_password:
          values.current_password,

        new_password:
          values.new_password,
      })

      return getCurrentUser()
    },

    onSuccess: (response) => {
      queryClient.setQueryData(
        authQueryKeys.currentUser,
        response,
      )

      navigate(
        '/dashboard',
        { replace: true },
      )
    },
  })

  const submit = form.handleSubmit(
    (values) => {
      mutation.reset()
      mutation.mutate(values)
    },
  )

  return (
    <main className="flex min-h-screen items-center justify-center bg-base px-5 py-10">
      <section className="w-full max-w-lg rounded-lg border border-edge bg-panel p-8 vx-surface sm:p-10">
        <div className="flex h-14 w-14 items-center justify-center rounded-lg border border-accent/30 bg-accent/10 text-accent">
          <KeyRound
            size={28}
            aria-hidden="true"
          />
        </div>

        <p className="mt-7 font-mono text-[10px] font-medium uppercase tracking-[0.18em] text-mute">
          Security Requirement
        </p>

        <h1 className="mt-3 font-mono text-2xl font-bold tracking-[0.02em] text-ink">
          Change your password
        </h1>

        <p className="mt-3 text-sm leading-6 text-dim">
          Your administrator account requires a password
          change before ZeroHackVPN management functions
          can be accessed.
        </p>

        <form
          className="mt-8 space-y-5"
          onSubmit={submit}
          noValidate
        >
          <PasswordField
            id="current_password"
            label="Current password"
            visible={showCurrent}
            toggle={() =>
              setShowCurrent(
                (current) => !current,
              )
            }
            disabled={mutation.isPending}
            error={
              form.formState.errors
                .current_password?.message
            }
            registration={form.register(
              'current_password',
            )}
          />

          <PasswordField
            id="new_password"
            label="New password"
            visible={showNew}
            toggle={() =>
              setShowNew(
                (current) => !current,
              )
            }
            disabled={mutation.isPending}
            error={
              form.formState.errors
                .new_password?.message
            }
            registration={form.register(
              'new_password',
            )}
          />

          <PasswordField
            id="confirm_password"
            label="Confirm new password"
            visible={showNew}
            toggle={() =>
              setShowNew(
                (current) => !current,
              )
            }
            disabled={mutation.isPending}
            error={
              form.formState.errors
                .confirm_password?.message
            }
            registration={form.register(
              'confirm_password',
            )}
          />

          {mutation.isError && (
            <div
              role="alert"
              className="rounded-md border border-danger/30 bg-danger/10 px-4 py-3 text-sm text-danger"
            >
              {getAuthErrorMessage(
                mutation.error,
              )}
            </div>
          )}

          <button
            type="submit"
            disabled={mutation.isPending}
            className="flex h-12 w-full items-center justify-center gap-2 vx-submit rounded-md bg-action px-5 text-sm font-semibold text-white transition hover:bg-action-hi disabled:cursor-not-allowed disabled:opacity-60"
          >
            {mutation.isPending ? (
              <>
                <LoaderCircle
                  size={18}
                  className="animate-spin"
                  aria-hidden="true"
                />
                Updating password...
              </>
            ) : (
              'Update password'
            )}
          </button>
        </form>

        <p className="mt-6 flex items-center justify-center gap-2 text-xs text-mute">
          <ShieldCheck
            size={15}
            className="text-online"
            aria-hidden="true"
          />
          Other active sessions will be revoked
        </p>
      </section>
    </main>
  )
}

type PasswordFieldProps = {
  id: string
  label: string
  visible: boolean
  toggle: () => void
  disabled: boolean
  error?: string
  registration: ReturnType<
    ReturnType<
      typeof useForm<PasswordChangeFormValues>
    >['register']
  >
}

function PasswordField({
  id,
  label,
  visible,
  toggle,
  disabled,
  error,
  registration,
}: PasswordFieldProps) {
  return (
    <div>
      <label
        htmlFor={id}
        className="mb-2 block text-sm font-medium text-dim"
      >
        {label}
      </label>

      <div className="relative">
        <input
          id={id}
          type={visible ? 'text' : 'password'}
          autoComplete={
            id === 'current_password'
              ? 'current-password'
              : 'new-password'
          }
          disabled={disabled}
          {...registration}
          className="h-12 w-full rounded-md border border-edge bg-base px-4 pr-12 text-sm text-ink outline-none transition focus:border-action focus:ring-4 focus:ring-action/20 disabled:cursor-not-allowed disabled:bg-raise"
        />

        <button
          type="button"
          disabled={disabled}
          onClick={toggle}
          className="absolute right-3 top-1/2 flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded-lg text-mute transition hover:bg-raise"
          aria-label={
            visible
              ? `Hide ${label.toLowerCase()}`
              : `Show ${label.toLowerCase()}`
          }
        >
          {visible ? (
            <EyeOff
              size={18}
              aria-hidden="true"
            />
          ) : (
            <Eye
              size={18}
              aria-hidden="true"
            />
          )}
        </button>
      </div>

      {error && (
        <p className="mt-2 text-sm text-danger">
          {error}
        </p>
      )}
    </div>
  )
}
