/*
 * Réveil de l'API quand elle est hébergée à part sur une offre gratuite qui la met en veille
 * (ex. SnapDeploy : page « Waking up » en 503, sans en-têtes CORS, réveil en 60-90 s).
 *
 * Pour le navigateur, cette page de veille n'est qu'une erreur réseau. On distingue donc :
 *  - « prêt »   : GET /healthz répond 200 avec CORS ;
 *  - « réveil » : erreur réseau => on déclenche le réveil par une requête de navigation
 *    (iframe invisible, en-tête Accept: text/html), puis on interroge /healthz jusqu'à 2 min.
 * Les appels concurrents partagent la même attente (mono-vol).
 */
import { create } from 'zustand'

export type ApiState = 'ok' | 'waking' | 'down'

export const useApiStatus = create<{
  state: ApiState
  set: (state: ApiState) => void
}>((set) => ({ state: 'ok', set: (state) => set({ state }) }))

const POLL_MS = 4000
const DEFAULT_TIMEOUT_MS = 120_000

let pending: Promise<boolean> | null = null

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

export async function isApiUp(origin: string): Promise<boolean> {
  try {
    const res = await fetch(`${origin}/healthz`, { cache: 'no-store' })
    return res.ok
  } catch {
    return false
  }
}

/** Requête de navigation vers l'API : c'est elle qui déclenche le réveil côté hébergeur. */
export function triggerWake(origin: string): void {
  if (typeof document === 'undefined') return
  const frame = document.createElement('iframe')
  frame.src = `${origin}/healthz`
  frame.setAttribute('aria-hidden', 'true')
  frame.setAttribute('sandbox', '') // aucun script, aucun accès : seule la requête compte
  frame.tabIndex = -1
  frame.style.cssText = 'position:absolute;width:0;height:0;border:0;visibility:hidden'
  document.body.appendChild(frame)
  setTimeout(() => frame.remove(), 15_000)
}

/**
 * Attend que l'API réponde. `origin` vide (API sur la même origine) : rien à faire.
 * Renvoie false après `timeoutMs` sans réponse.
 */
export function waitForApi(
  origin: string,
  timeoutMs = DEFAULT_TIMEOUT_MS
): Promise<boolean> {
  if (!origin) return Promise.resolve(true)
  if (pending) return pending
  const { set } = useApiStatus.getState()
  pending = (async () => {
    if (await isApiUp(origin)) {
      set('ok')
      return true
    }
    set('waking')
    triggerWake(origin)
    const deadline = Date.now() + timeoutMs
    let attempts = 0
    while (Date.now() < deadline) {
      await sleep(POLL_MS)
      if (await isApiUp(origin)) {
        set('ok')
        return true
      }
      attempts += 1
      if (attempts % 8 === 0) triggerWake(origin) // relance toutes les ~30 s
    }
    set('down')
    return false
  })().finally(() => {
    pending = null
  })
  return pending
}
