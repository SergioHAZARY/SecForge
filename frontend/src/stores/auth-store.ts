/*
 * Stockage des jetons :
 * - access token : en mémoire uniquement (jamais persistant) ;
 * - refresh token : sessionStorage (effacé à la fermeture de l'onglet), rotation à chaque usage
 *   et révocation de la famille côté serveur en cas de réutilisation.
 * Combiné à la CSP stricte servie par nginx, cela limite fortement l'impact d'un XSS.
 */
import { create } from 'zustand'
import { type User } from '@/lib/types'

const REFRESH_KEY = 'secforge-rt'

function readRefresh(): string {
  try {
    return sessionStorage.getItem(REFRESH_KEY) ?? ''
  } catch {
    return ''
  }
}

interface AuthState {
  auth: {
    user: User | null
    accessToken: string
    refreshToken: string
    setUser: (user: User | null) => void
    setTokens: (access: string, refresh: string) => void
    reset: () => void
  }
}

export const useAuthStore = create<AuthState>()((set) => ({
  auth: {
    user: null,
    accessToken: '',
    refreshToken: readRefresh(),
    setUser: (user) => set((s) => ({ auth: { ...s.auth, user } })),
    setTokens: (accessToken, refreshToken) => {
      try {
        sessionStorage.setItem(REFRESH_KEY, refreshToken)
      } catch {
        /* navigation privée */
      }
      set((s) => ({ auth: { ...s.auth, accessToken, refreshToken } }))
    },
    reset: () => {
      try {
        sessionStorage.removeItem(REFRESH_KEY)
      } catch {
        /* ignore */
      }
      set((s) => ({
        auth: { ...s.auth, user: null, accessToken: '', refreshToken: '' },
      }))
    },
  },
}))

export const socLevel = (user: User | null): number =>
  !user ? 0 : user.role === 'admin' ? 3 : user.soc_level
