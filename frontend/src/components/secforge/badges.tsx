import {
  CheckCircle2,
  CircleAlert,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  ShieldX,
  TrendingDown,
  TrendingUp,
  Minus,
  ArrowLeftRight,
} from 'lucide-react'
import { GATE_CLASSES, SEVERITY_CLASSES } from '@/lib/format'
import { useI18n, type MessageKey } from '@/lib/i18n'
import type {
  AlertStatus,
  FindingStatus,
  Gate,
  IncidentStatus,
  ScanStatus,
  Severity,
  Trend,
} from '@/lib/types'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'

export function SeverityBadge({
  severity,
  className,
}: {
  severity: Severity
  className?: string
}) {
  return (
    <Badge
      className={cn(
        'min-w-20 justify-center font-semibold tracking-wide',
        SEVERITY_CLASSES[severity],
        className
      )}
    >
      {severity}
    </Badge>
  )
}

const GATE_ICONS: Record<Gate, React.ElementType> = {
  passed: ShieldCheck,
  warning: ShieldAlert,
  failed: ShieldX,
  blocked: ShieldOff,
  exception: ShieldAlert,
}

export function GateBadge({ gate }: { gate: Gate | null }) {
  const { t } = useI18n()
  if (!gate) return <span className='text-muted-foreground'>—</span>
  const Icon = GATE_ICONS[gate]
  return (
    <Badge variant='outline' className={cn('gap-1', GATE_CLASSES[gate])}>
      <Icon className='size-3.5' />
      {t(`gate.${gate}` as MessageKey)}
    </Badge>
  )
}

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const { t } = useI18n()
  const styles: Record<ScanStatus, string> = {
    queued: 'border-slate-500/40 text-slate-300',
    running: 'border-sky-500/40 text-sky-300',
    completed: 'border-emerald-500/40 text-emerald-300',
    failed: 'border-red-500/40 text-red-300',
  }
  return (
    <Badge variant='outline' className={cn('gap-1', styles[status])}>
      {status === 'running' || status === 'queued' ? (
        <Loader2 className='size-3 animate-spin' />
      ) : status === 'completed' ? (
        <CheckCircle2 className='size-3' />
      ) : (
        <CircleAlert className='size-3' />
      )}
      {t(`scan.status.${status}` as MessageKey)}
    </Badge>
  )
}

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  const { t } = useI18n()
  const styles: Record<FindingStatus, string> = {
    open: 'border-red-500/40 text-red-300',
    triaged: 'border-sky-500/40 text-sky-300',
    false_positive: 'border-slate-500/40 text-slate-300',
    accepted: 'border-amber-500/40 text-amber-300',
    fixed: 'border-emerald-500/40 text-emerald-300',
  }
  return (
    <Badge variant='outline' className={styles[status]}>
      {t(`finding.status.${status}` as MessageKey)}
    </Badge>
  )
}

export function AlertStatusBadge({ status }: { status: AlertStatus }) {
  const { t } = useI18n()
  const styles: Record<AlertStatus, string> = {
    new: 'border-red-500/50 text-red-300',
    in_progress: 'border-sky-500/40 text-sky-300',
    true_positive: 'border-orange-500/40 text-orange-300',
    false_positive: 'border-slate-500/40 text-slate-300',
    benign: 'border-emerald-500/40 text-emerald-300',
    escalated: 'border-fuchsia-500/40 text-fuchsia-300',
    closed: 'border-slate-600/40 text-slate-400',
  }
  return (
    <Badge variant='outline' className={styles[status]}>
      {t(`soc.alert.${status}` as MessageKey)}
    </Badge>
  )
}

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  const { t } = useI18n()
  return (
    <Badge
      variant='outline'
      className={
        status === 'closed'
          ? 'text-slate-400'
          : 'border-fuchsia-500/40 text-fuchsia-300'
      }
    >
      {t(`soc.incident.${status}` as MessageKey)}
    </Badge>
  )
}

export function TrendBadge({ trend }: { trend: Trend | undefined }) {
  const { t } = useI18n()
  if (!trend?.badge) return null
  const map = {
    better: {
      icon: TrendingDown,
      cls: 'text-emerald-400 border-emerald-500/40',
    },
    worse: { icon: TrendingUp, cls: 'text-red-400 border-red-500/40' },
    stable: { icon: Minus, cls: 'text-slate-300 border-slate-500/40' },
    mixed: { icon: ArrowLeftRight, cls: 'text-amber-300 border-amber-500/40' },
  } as const
  const { icon: Icon, cls } = map[trend.badge]
  return (
    <Badge
      variant='outline'
      className={cn('gap-1', cls)}
      title={`+${trend.new ?? 0} / -${trend.resolved ?? 0}`}
    >
      <Icon className='size-3.5' />
      {t(`scan.trend.${trend.badge}` as MessageKey)}
      <span className='text-muted-foreground'>
        (+{trend.new ?? 0} / −{trend.resolved ?? 0})
      </span>
    </Badge>
  )
}

export function TierBadge({ tier }: { tier: number }) {
  const { lang } = useI18n()
  return (
    <Badge variant='secondary' className='font-mono'>
      {lang === 'fr' ? `N${tier}` : `L${tier}`}
    </Badge>
  )
}
