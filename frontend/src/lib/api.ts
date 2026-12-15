/* Client HTTP de l'API SecForge : jeton Bearer, langue, rafraîchissement automatique (mono-vol). */
import axios, { AxiosError, type InternalAxiosRequestConfig } from 'axios'
import { useAuthStore } from '@/stores/auth-store'
import { waitForApi } from '@/lib/api-wake'
import { getLang, translate } from '@/lib/i18n'
import type {
  Alert,
  AlertDetail,
  Dashboard,
  DetectionRule,
  Finding,
  FindingDetail,
  FindingPage,
  Incident,
  IncidentDetail,
  LogEvent,
  MitreTactic,
  PlaybookView,
  Project,
  ProjectDetail,
  Remediation,
  Scan,
  ScanDetail,
  SocMetrics,
  TokenPair,
  User,
  VeilleItem,
} from '@/lib/types'

/**
 * Origine de l'API. Vide (défaut) : même origine, derrière le proxy nginx (docker compose, Helm).
 * Renseignée au build (VITE_API_ORIGIN) quand l'interface est servie séparément, ex. Firebase Hosting.
 */
export const API_ORIGIN = (import.meta.env.VITE_API_ORIGIN ?? '').replace(
  /\/+$/,
  ''
)
export const API_BASE = `${API_ORIGIN}/api/v1`

export const http = axios.create({ baseURL: API_BASE, timeout: 60_000 })

http.interceptors.request.use((config) => {
  const token = useAuthStore.getState().auth.accessToken
  if (token) config.headers.Authorization = `Bearer ${token}`
  config.headers['Accept-Language'] = getLang()
  return config
})

let refreshing: Promise<string> | null = null

/** Échange le refresh token contre une nouvelle paire ; une seule requête concurrente. */
export async function refreshTokens(): Promise<string> {
  const { auth } = useAuthStore.getState()
  if (!auth.refreshToken) throw new Error('no refresh token')
  if (!refreshing) {
    refreshing = axios
      .post<TokenPair>(`${API_BASE}/auth/refresh`, {
        refresh_token: auth.refreshToken,
      })
      .then(({ data }) => {
        useAuthStore
          .getState()
          .auth.setTokens(data.access_token, data.refresh_token)
        return data.access_token
      })
      .finally(() => {
        refreshing = null
      })
  }
  return refreshing
}

http.interceptors.response.use(
  (r) => r,
  async (error: AxiosError) => {
    const original = error.config as
      | (InternalAxiosRequestConfig & { _retry?: boolean; _woken?: boolean })
      | undefined
    // API hébergée à part et en veille : erreur réseau sans réponse => réveil, puis une seule relance.
    // La requête n'a pas atteint l'application (page de veille de l'hébergeur), la relance est sûre.
    if (API_ORIGIN && !error.response && original && !original._woken) {
      original._woken = true
      if (await waitForApi(API_ORIGIN)) return http(original)
    }
    if (
      error.response?.status === 401 &&
      original &&
      !original._retry &&
      !original.url?.startsWith('/auth/')
    ) {
      original._retry = true
      try {
        const token = await refreshTokens()
        original.headers.Authorization = `Bearer ${token}`
        return http(original)
      } catch {
        useAuthStore.getState().auth.reset()
      }
    }
    return Promise.reject(error)
  }
)

/** Message d'erreur localisé renvoyé par l'API (`detail`), sinon générique. */
export function apiErrorMessage(error: unknown, fallback: string): string {
  if (
    error instanceof AxiosError &&
    !error.response &&
    error.code !== 'ERR_CANCELED'
  ) {
    return translate(getLang(), 'api.down')
  }
  if (error instanceof AxiosError) {
    const detail = (error.response?.data as { detail?: unknown } | undefined)
      ?.detail
    if (typeof detail === 'string') return detail
    if (Array.isArray(detail) && detail[0]?.msg) return String(detail[0].msg)
  }
  return fallback
}

async function download(url: string, filename: string): Promise<void> {
  const res = await http.get(url, { responseType: 'blob' })
  const href = URL.createObjectURL(res.data as Blob)
  const a = document.createElement('a')
  a.href = href
  a.download = filename
  a.rel = 'noopener'
  a.click()
  URL.revokeObjectURL(href)
}

type Params = Record<
  string,
  string | number | boolean | string[] | undefined | null
>

function clean(params: Params): URLSearchParams {
  const sp = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => {
    if (v === undefined || v === null || v === '') return
    if (Array.isArray(v)) v.forEach((x) => sp.append(k, x))
    else sp.append(k, String(v))
  })
  return sp
}

export const api = {
  login: (email: string, password: string) =>
    http
      .post<TokenPair>('/auth/login', { email, password })
      .then((r) => r.data),
  register: (
    email: string,
    password: string,
    full_name: string,
    locale: string
  ) =>
    http
      .post<User>('/auth/register', { email, password, full_name, locale })
      .then((r) => r.data),
  logout: (refresh_token: string) =>
    http.post('/auth/logout', { refresh_token }),
  me: () => http.get<User>('/auth/me').then((r) => r.data),
  updateMe: (data: Partial<Pick<User, 'full_name' | 'locale'>>) =>
    http.patch<User>('/auth/me', data).then((r) => r.data),
  changePassword: (current_password: string, new_password: string) =>
    http.post('/auth/me/password', { current_password, new_password }),

  dashboard: () => http.get<Dashboard>('/dashboard').then((r) => r.data),
  projects: () => http.get<Project[]>('/projects').then((r) => r.data),
  project: (id: string) =>
    http.get<ProjectDetail>(`/projects/${id}`).then((r) => r.data),
  deleteProject: (id: string) => http.delete(`/projects/${id}`),

  scans: (params: Params = {}) =>
    http.get<Scan[]>('/scans', { params: clean(params) }).then((r) => r.data),
  scan: (id: string) =>
    http.get<ScanDetail>(`/scans/${id}`).then((r) => r.data),
  submitScan: (repo_url: string, ref?: string) =>
    http
      .post<Scan>('/scans', { repo_url, ref: ref || null })
      .then((r) => r.data),
  rescan: (id: string) =>
    http.post<Scan>(`/scans/${id}/rescan`).then((r) => r.data),
  findings: (scanId: string, params: Params) =>
    http
      .get<FindingPage>(`/scans/${scanId}/findings`, { params: clean(params) })
      .then((r) => r.data),
  finding: (id: string) =>
    http.get<FindingDetail>(`/findings/${id}`).then((r) => r.data),
  triage: (
    id: string,
    status: string,
    justification: string,
    expires_at?: string | null
  ) =>
    http
      .patch<Finding>(`/findings/${id}`, {
        status,
        justification,
        expires_at: expires_at || null,
      })
      .then((r) => r.data),
  createRemediation: (scanId: string, finding_ids?: string[]) =>
    http
      .post<Remediation>(`/scans/${scanId}/remediations`, {
        finding_ids: finding_ids ?? null,
      })
      .then((r) => r.data),
  remediations: (scanId: string) =>
    http
      .get<Remediation[]>(`/scans/${scanId}/remediations`)
      .then((r) => r.data),
  downloadReport: (scanId: string, format: 'json' | 'sarif' | 'html' | 'pdf') =>
    download(
      `/scans/${scanId}/report?format=${format}`,
      `secforge-${scanId.slice(0, 8)}.${format}`
    ),
  downloadSbom: (scanId: string) =>
    download(`/scans/${scanId}/sbom`, `sbom-${scanId.slice(0, 8)}.cdx.json`),

  veille: () =>
    http
      .get<{
        total: number
        kev_matches: number
        kev_catalog_size: number
        items: VeilleItem[]
      }>('/veille/vulnerabilities')
      .then((r) => r.data),
  importKev: (payload: unknown) =>
    http.post<{ imported: number }>('/veille/kev', payload).then((r) => r.data),

  users: () => http.get<User[]>('/users').then((r) => r.data),
  updateUser: (
    id: string,
    data: Partial<Pick<User, 'role' | 'soc_level' | 'is_active'>>
  ) => http.patch<User>(`/users/${id}`, data).then((r) => r.data),

  soc: {
    metrics: (days = 30) =>
      http
        .get<SocMetrics>('/soc/metrics', { params: { days } })
        .then((r) => r.data),
    mitre: () => http.get<MitreTactic[]>('/soc/mitre').then((r) => r.data),
    playbooks: () =>
      http.get<PlaybookView[]>('/soc/playbooks').then((r) => r.data),
    alerts: (params: Params) =>
      http
        .get<{ items: Alert[]; total: number }>('/soc/alerts', {
          params: clean(params),
        })
        .then((r) => r.data),
    alert: (id: string) =>
      http.get<AlertDetail>(`/soc/alerts/${id}`).then((r) => r.data),
    setAlertStatus: (id: string, status: string, reason: string) =>
      http
        .post<Alert>(`/soc/alerts/${id}/status`, { status, reason })
        .then((r) => r.data),
    assignAlert: (id: string) =>
      http.post<Alert>(`/soc/alerts/${id}/assign`).then((r) => r.data),
    escalate: (id: string, note: string, incident_id?: string) =>
      http
        .post<Incident>(`/soc/alerts/${id}/escalate`, {
          note,
          incident_id: incident_id || null,
        })
        .then((r) => r.data),
    incidents: (params: Params = {}) =>
      http
        .get<Incident[]>('/soc/incidents', { params: clean(params) })
        .then((r) => r.data),
    incident: (id: string) =>
      http.get<IncidentDetail>(`/soc/incidents/${id}`).then((r) => r.data),
    declare: (data: {
      title: string
      description: string
      severity: string
      playbook: string
      tlp: string
    }) => http.post<Incident>('/soc/incidents', data).then((r) => r.data),
    updateIncident: (id: string, data: Record<string, unknown>) =>
      http.patch<Incident>(`/soc/incidents/${id}`, data).then((r) => r.data),
    escalateIncident: (id: string, message: string) =>
      http
        .post<Incident>(`/soc/incidents/${id}/escalate`, { message })
        .then((r) => r.data),
    comment: (id: string, message: string) =>
      http.post(`/soc/incidents/${id}/comments`, { message }),
    addObservable: (
      id: string,
      data: { type: string; value: string; ioc: boolean; note: string }
    ) => http.post(`/soc/incidents/${id}/observables`, data),
    toggleTask: (incidentId: string, taskId: string) =>
      http.patch(`/soc/incidents/${incidentId}/tasks/${taskId}`),
    rules: () => http.get<DetectionRule[]>('/soc/rules').then((r) => r.data),
    createRule: (data: Record<string, unknown>) =>
      http.post<DetectionRule>('/soc/rules', data).then((r) => r.data),
    updateRule: (id: string, data: Record<string, unknown>) =>
      http.patch<DetectionRule>(`/soc/rules/${id}`, data).then((r) => r.data),
    deleteRule: (id: string) => http.delete(`/soc/rules/${id}`),
    testRule: (data: Record<string, unknown>) =>
      http
        .post<{
          events_evaluated: number
          hits: number
          samples: {
            key: string
            src_ip: string | null
            evidence: Record<string, unknown>
          }[]
        }>('/soc/rules/test', data)
        .then((r) => r.data),
    hunt: (data: Record<string, unknown>) =>
      http.post<LogEvent[]>('/soc/hunt', data).then((r) => r.data),
    events: (params: Params = {}) =>
      http
        .get<LogEvent[]>('/soc/events', { params: clean(params) })
        .then((r) => r.data),
    ingest: (content: string, format: string, host: string) =>
      http
        .post<{
          stored: number
          alerts_created: number
          rejected_lines: number
        }>('/soc/ingest', { content, format, host })
        .then((r) => r.data),
  },
}
