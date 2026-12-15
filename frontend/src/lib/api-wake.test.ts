import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  openWakeWindow,
  triggerWake,
  useApiStatus,
  waitForApi,
} from './api-wake'

const ORIGIN = 'https://api.example.test'

describe('réveil de l’API', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    useApiStatus.getState().set('ok')
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
    document.body.innerHTML = ''
  })

  it('ne fait rien si l’API est sur la même origine', async () => {
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
    await expect(waitForApi('')).resolves.toBe(true)
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('API déjà prête : aucun bandeau', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true }))
    await expect(waitForApi(ORIGIN)).resolves.toBe(true)
    expect(useApiStatus.getState().state).toBe('ok')
  })

  it('API en veille : déclenche le réveil, attend, puis repasse à « ok »', async () => {
    let calls = 0
    vi.stubGlobal(
      'fetch',
      vi.fn(() => {
        calls += 1
        return calls < 4
          ? Promise.reject(new TypeError('Failed to fetch'))
          : Promise.resolve({ ok: true })
      })
    )
    const done = waitForApi(ORIGIN)
    const again = waitForApi(ORIGIN) // mono-vol : même promesse
    await vi.advanceTimersByTimeAsync(0)
    expect(useApiStatus.getState().state).toBe('waking')
    expect(
      document.querySelector(`iframe[src="${ORIGIN}/healthz"]`)
    ).not.toBeNull()
    await vi.advanceTimersByTimeAsync(20_000)
    await expect(done).resolves.toBe(true)
    await expect(again).resolves.toBe(true)
    expect(useApiStatus.getState().state).toBe('ok')
  })

  it('API muette : passe à « down » après le délai', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('x')))
    const done = waitForApi(ORIGIN, 10_000)
    await vi.advanceTimersByTimeAsync(15_000)
    await expect(done).resolves.toBe(false)
    expect(useApiStatus.getState().state).toBe('down')
  })

  it('iframe de réveil sans référent, retirée ensuite', async () => {
    triggerWake(ORIGIN)
    const frame = document.querySelector('iframe')!
    expect(frame.referrerPolicy).toBe('no-referrer')
    expect(frame.getAttribute('sandbox')).toBe(
      'allow-scripts allow-same-origin'
    )
    await vi.advanceTimersByTimeAsync(101_000)
    expect(document.querySelector('iframe')).toBeNull()
  })

  it('fenêtre de réveil refermée dès que l’API répond', async () => {
    const popup: { close: () => void; opener: unknown } = {
      close: vi.fn(),
      opener: window,
    }
    vi.stubGlobal(
      'open',
      vi.fn(() => popup)
    )
    let calls = 0
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        ++calls < 3
          ? Promise.reject(new TypeError('x'))
          : Promise.resolve({ ok: true })
      )
    )
    expect(openWakeWindow(ORIGIN)).toBe(true)
    expect(popup.opener).toBeNull()
    await vi.advanceTimersByTimeAsync(10_000)
    expect(popup.close).toHaveBeenCalled()
    expect(useApiStatus.getState().state).toBe('ok')
  })
})
