import axios, {
  type AxiosAdapter,
  type InternalAxiosRequestConfig,
} from 'axios'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { useAuthStore } from '@/stores/auth-store'
import { apiErrorMessage, http, refreshTokens } from './api'

function respond(
  config: InternalAxiosRequestConfig,
  status: number,
  data: unknown
) {
  return Promise.resolve({ data, status, statusText: '', headers: {}, config })
}

describe('client API', () => {
  beforeEach(() =>
    useAuthStore.getState().auth.setTokens('old-access', 'refresh-1')
  )
  afterEach(() => vi.restoreAllMocks())

  it('ajoute Authorization et Accept-Language', async () => {
    const seen: Record<string, unknown>[] = []
    http.defaults.adapter = ((config) => {
      seen.push({ ...config.headers })
      return respond(config, 200, { ok: true })
    }) as AxiosAdapter
    await http.get('/dashboard')
    expect(seen[0].Authorization).toBe('Bearer old-access')
    expect(['fr', 'en']).toContain(seen[0]['Accept-Language'])
  })

  it('rafraîchit une seule fois pour des 401 concurrents puis rejoue', async () => {
    const post = vi.spyOn(axios, 'post').mockImplementation(
      () =>
        new Promise((r) =>
          setTimeout(
            () =>
              r({
                data: {
                  access_token: 'new-access',
                  refresh_token: 'refresh-2',
                },
              }),
            5
          )
        )
    )
    http.defaults.adapter = ((config) =>
      config.headers.Authorization === 'Bearer new-access'
        ? respond(config, 200, { url: config.url })
        : Promise.reject(
            Object.assign(
              new axios.AxiosError('401', 'ERR', config, null, {
                status: 401,
                data: {},
                statusText: '',
                headers: {},
                config,
              } as never)
            )
          )) as AxiosAdapter
    const [a, b] = await Promise.all([
      http.get('/scans'),
      http.get('/projects'),
    ])
    expect(a.data.url).toBe('/scans')
    expect(b.data.url).toBe('/projects')
    expect(post).toHaveBeenCalledTimes(1)
    expect(useAuthStore.getState().auth.refreshToken).toBe('refresh-2')
  })

  it('échoue proprement sans refresh token', async () => {
    useAuthStore.getState().auth.reset()
    await expect(refreshTokens()).rejects.toThrow()
  })

  it("extrait le message d'erreur localisé de l'API", () => {
    const err = new axios.AxiosError('x', 'ERR', undefined, null, {
      status: 422,
      data: { detail: 'URL de dépôt refusée : scheme.' },
      statusText: '',
      headers: {},
      config: {} as never,
    } as never)
    expect(apiErrorMessage(err, 'fallback')).toBe(
      'URL de dépôt refusée : scheme.'
    )
    expect(apiErrorMessage(new Error('x'), 'fallback')).toBe('fallback')
  })
})
