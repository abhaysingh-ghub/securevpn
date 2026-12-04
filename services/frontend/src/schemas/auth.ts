import { z } from 'zod'

export const loginSchema = z.object({
  username: z
    .string()
    .trim()
    .min(1, 'Username is required')
    .max(64, 'Username is too long'),

  password: z
    .string()
    .min(1, 'Password is required')
    .max(1024, 'Password is too long'),
})

export type LoginFormValues =
  z.infer<typeof loginSchema>

export const passwordChangeSchema = z
  .object({
    current_password: z
      .string()
      .min(1, 'Current password is required')
      .max(1024, 'Password is too long'),

    new_password: z
      .string()
      .min(1, 'New password is required')
      .max(1024, 'Password is too long'),

    confirm_password: z
      .string()
      .min(1, 'Please confirm the new password')
      .max(1024, 'Password is too long'),
  })
  .refine(
    (values) =>
      values.new_password
      === values.confirm_password,
    {
      path: ['confirm_password'],
      message: 'Passwords do not match',
    },
  )

export type PasswordChangeFormValues =
  z.infer<typeof passwordChangeSchema>
