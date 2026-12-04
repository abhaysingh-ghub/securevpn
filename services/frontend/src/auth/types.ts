export type AuthUser = {
  id: string
  username: string
  display_name: string
  email: string | null
  must_change_password: boolean
  roles: string[]
  permissions: string[]
}

export type AuthenticatedResponse = {
  authenticated: true
  user: AuthUser
}

export type LogoutResponse = {
  authenticated: false
}

export type LoginRequest = {
  username: string
  password: string
}

export type PasswordChangeRequest = {
  current_password: string
  new_password: string
}
