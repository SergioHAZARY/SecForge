/*
 * Réveil de l'API quand elle est hébergée à part sur une offre gratuite qui la met en veille
 * (ex. SnapDeploy : page « Waking up » en 503, sans en-têtes CORS, réveil en 60-90 s).
 *
 * Pour le navigateur, cette page de veille n'est qu'une erreur réseau. On distingue donc :
 *  - « prêt »   : GET /healthz répond 200 avec CORS ;
 *  - « réveil » : erreur réseau => on charge la page de réveil de l'hébergeur dans une iframe
 *    invisible (SnapDeploy ne réveille un conteneur que pour une visite de navigateur : sa page
 *    doit pouvoir exécuter son script), puis on interroge /healthz jusqu'à 2 min.
 *    Secours : `openWakeWindow()` (sur clic) ouvre cette page dans une petite fenêtre, refermée
 *    automatiquement dès que l'API répond.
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
let wakeWindow: Window | null = null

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
  // Origine distincte de l'interface : la page de réveil ne peut rien lire ni modifier ici.
  // Son script peut tourner (c'est lui qui réveille le conteneur), mais ni navigation de l'onglet,
  // ni fenêtres, ni formulaires.
  frame.setAttribute('sandbox', 'allow-scripts allow-same-origin')
  frame.referrerPolicy = 'no-referrer'
  frame.tabIndex = -1
  frame.style.cssText =
    'position:absolute;width:0;height:0;border:0;visibility:hidden'
  document.body.appendChild(frame)
  setTimeout(() => frame.remove(), 100_000)
}

/** Secours, à appeler depuis un clic : page de réveil dans une petite fenêtre, refermée une fois l'API prête. */
export function openWakeWindow(origin: string): boolean {
  if (!origin || typeof window === 'undefined') return false
  wakeWindow = window.open(
    `${origin}/healthz`,
    'secforge-wake',
    'popup,width=520,height=680'
  )
  // Pas de référence vers l'onglet SecForge depuis la fenêtre ouverte (anti-tabnabbing).
  if (wakeWindow) wakeWindow.opener = null
  void waitForApi(origin)
  return wakeWindow !== null
}

function closeWakeWindow(): void {
  try {
    wakeWindow?.close()
  } catch {
    /* fenêtre déjà fermée */
  }
  wakeWindow = null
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
        closeWakeWindow()
        return true
      }
      attempts += 1
      if (attempts % 20 === 0) triggerWake(origin) // nouvelle tentative toutes les ~80 s
    }
    set('down')
    return false
  })().finally(() => {
    pending = null
  })
  return pending
}
