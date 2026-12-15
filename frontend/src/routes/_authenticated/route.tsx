import { createFileRoute, redirect } from '@tanstack/react-router'
import { useAuthStore } from '@/stores/auth-store'
import { api, refreshTokens } from '@/lib/api'
import { AuthenticatedLayout } from '@/components/layout/authenticated-layout'

/**
 * Garde d'authentification : sans refresh token => /sign-in. Au premier chargement (access token
 * absent car jamais persisté), on obtient une nouvelle paire puis le profil courant.
 */
export const Route = createFileRoute('/_authenticated')({
  beforeLoad: async ({ location }) => {
    const { auth } = useAuthStore.getState()
    if (!auth.refreshToken) {
      throw redirect({ to: '/sign-in', search: { redirect: location.href } })
    }
    try {
      if (!auth.accessToken) await refreshTokens()
      if (!useAuthStore.getState().auth.user) {
        useAuthStore.getState().auth.setUser(await api.me())
      }
    } catch {
      useAuthStore.getState().auth.reset()
      throw redirect({ to: '/sign-in', search: { redirect: location.href } })
    }
  },
  component: AuthenticatedLayout,
})
