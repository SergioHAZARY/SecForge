import { type Lang } from '@/lib/i18n'
import type { Gate, Severity } from '@/lib/types'

export const SEVERITY_COLORS: Record<Severity, string> = {
  CRITICAL: '#b91c1c',
  HIGH: '#ef4444',
  MEDIUM: '#f59e0b',
  LOW: '#3b82f6',
  INFO: '#64748b',
}

export const SEVERITY_CLASSES: Record<Severity, string> = {
  CRITICAL: 'bg-red-700 text-white border-transparent',
  HIGH: 'bg-red-500/90 text-white border-transparent',
  MEDIUM: 'bg-amber-500/90 text-black border-transparent',
  LOW: 'bg-blue-500/90 text-white border-transparent',
  INFO: 'bg-slate-500/80 text-white border-transparent',
}

export const GATE_CLASSES: Record<Gate, string> = {
  passed: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/40',
  warning: 'bg-amber-500/15 text-amber-400 border-amber-500/40',
  failed: 'bg-red-500/15 text-red-400 border-red-500/40',
  blocked: 'bg-red-700/25 text-red-300 border-red-600/60',
  exception: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
}

export const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
}

export function formatDate(
  value: string | null | undefined,
  lang: Lang,
  withTime = true
): string {
  if (!value) return '—'
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return '—'
  return new Intl.DateTimeFormat(lang === 'fr' ? 'fr-FR' : 'en-GB', {
    dateStyle: 'medium',
    ...(withTime ? { timeStyle: 'short' } : {}),
  }).format(d)
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '—'
  if (ms < 1000) return `${ms} ms`
  const s = Math.round(ms / 1000)
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`
}

export function scanDurationMs(
  started: string | null,
  finished: string | null
): number | null {
  if (!started || !finished) return null
  return new Date(finished).getTime() - new Date(started).getTime()
}

export function riskColor(score: number | null | undefined): string {
  if (score === null || score === undefined) return 'text-muted-foreground'
  if (score < 10) return 'text-emerald-400'
  if (score < 30) return 'text-lime-400'
  if (score < 50) return 'text-amber-400'
  if (score < 70) return 'text-orange-400'
  return 'text-red-400'
}

export function shortSha(sha: string | null | undefined): string {
  return sha ? sha.slice(0, 10) : '—'
}

export function repoName(url: string): string {
  try {
    return new URL(url).pathname.replace(/^\/|\.git$/g, '')
  } catch {
    return url
  }
}

export function initials(name: string, email: string): string {
  const source = name.trim() || email
  const parts = source.split(/[\s@._-]+/).filter(Boolean)
  return ((parts[0]?.[0] ?? '?') + (parts[1]?.[0] ?? '')).toUpperCase()
}
