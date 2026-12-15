import { beforeEach, describe, expect, it } from 'vitest'
import type { User } from '@/lib/types'
import { socLevel, useAuthStore } from './auth-store'

const user = (role: 'admin' | 'user', soc: number) =>
  ({ role, soc_level: soc }) as User

describe('auth-store', () => {
  beforeEach(() => useAuthStore.getState().auth.reset())

  it("ne persiste que le refresh token (sessionStorage), jamais l'access token", () => {
    useAuthStore.getState().auth.setTokens('access-xyz', 'refresh-abc')
    expect(sessionStorage.getItem('secforge-rt')).toBe('refresh-abc')
    expect(JSON.stringify(sessionStorage)).not.toContain('access-xyz')
    expect(localStorage.length).toBe(0)
    useAuthStore.getState().auth.reset()
    expect(sessionStorage.getItem('secforge-rt')).toBeNull()
    expect(useAuthStore.getState().auth.accessToken).toBe('')
  })

  it('niveau SOC effectif (admin = N3)', () => {
    expect(socLevel(null)).toBe(0)
    expect(socLevel(user('user', 2))).toBe(2)
    expect(socLevel(user('admin', 0))).toBe(3)
  })
})
