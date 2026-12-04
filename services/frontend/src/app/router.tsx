import { ConsoleThemeProvider } from '../components/ConsoleTheme'
import {
  Navigate,
  createBrowserRouter,
} from 'react-router-dom'
import { RequireAuth } from '../auth/RequireAuth'
import { AppShell } from '../layouts/AppShell'
import { DashboardPage } from '../pages/DashboardPage'
import { InfrastructurePage } from '../pages/InfrastructurePage'
import { LoginPage } from '../pages/LoginPage'
import { PasswordChangePage } from '../pages/PasswordChangePage'
import { VpnUsersPage } from '../pages/VpnUsersPage'
import { BulkImportsPage } from '../pages/BulkImportsPage'

export const router = createBrowserRouter([
  {
    path: '/',
    element: (
      <Navigate
        to="/dashboard"
        replace
      />
    ),
  },
  {
    path: '/login',
    element: <LoginPage />,
  },
  {
    path: '/password-change',
    element: (
      <RequireAuth requirePasswordChange>
        <PasswordChangePage />
      </RequireAuth>
    ),
  },
  {
    element: (
      <RequireAuth>
        <ConsoleThemeProvider><AppShell /></ConsoleThemeProvider>
      </RequireAuth>
    ),
    children: [
      { path: '/bulk-imports', element: <BulkImportsPage /> },
      { path: '/infrastructure', element: <InfrastructurePage /> },
      {
        path: '/dashboard',
        element: <DashboardPage />,
      },
      {
        path: '/vpn-users',
        element: <VpnUsersPage />,
      },
    ],
  },
  {
    path: '*',
    element: (
      <Navigate
        to="/dashboard"
        replace
      />
    ),
  },
])
