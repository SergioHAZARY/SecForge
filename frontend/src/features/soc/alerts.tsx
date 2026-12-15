import { useState } from 'react'
import {
  keepPreviousData,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import {
  ArrowUpRight,
  CheckCheck,
  Hand,
  ShieldQuestion,
  ThumbsDown,
} from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { formatDate } from '@/lib/format'
import { useI18n, type MessageKey } from '@/lib/i18n'
import type { Alert, AlertStatus } from '@/lib/types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { Switch } from '@/components/ui/switch'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { Main } from '@/components/layout/main'
import {
  AlertStatusBadge,
  SeverityBadge,
  TierBadge,
} from '@/components/secforge/badges'
import {
  AppHeader,
  CodeBlock,
  EmptyState,
  LoadingBlock,
  PageTitle,
  Section,
} from '@/components/secforge/common'

const OPEN: AlertStatus[] = ['new', 'in_progress', 'escalated']

function AlertSheet({
  alertId,
  onClose,
}: {
  alertId: string | null
  onClose: () => void
}) {
  const { t, lang } = useI18n()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const [reason, setReason] = useState('')
  const { data } = useQuery({
    queryKey: ['alert', alertId, lang],
    queryFn: () => api.soc.alert(alertId!),
    enabled: !!alertId,
  })
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['alerts'] })
    qc.invalidateQueries({ queryKey: ['alert', alertId] })
    qc.invalidateQueries({ queryKey: ['soc-metrics'] })
  }
  const assign = useMutation({
    mutationFn: () => api.soc.assignAlert(alertId!),
    onSuccess: refresh,
  })
  const qualify = useMutation({
    mutationFn: (status: AlertStatus) =>
      api.soc.setAlertStatus(alertId!, status, reason),
    onSuccess: () => {
      setReason('')
      refresh()
    },
  })
  const escalate = useMutation({
    mutationFn: () => api.soc.escalate(alertId!, reason),
    onSuccess: (inc) => {
      toast.success(t('soc.escalated'))
      refresh()
      navigate({
        to: '/soc/incidents/$incidentId',
        params: { incidentId: inc.id },
      })
    },
  })
  const actionable = data && ['new', 'in_progress'].includes(data.status)

  return (
    <Sheet open={!!alertId} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className='w-full overflow-y-auto sm:max-w-2xl'>
        <SheetHeader>
          <SheetTitle className='pe-6'>{data?.title}</SheetTitle>
          <SheetDescription>{data?.description}</SheetDescription>
        </SheetHeader>
        {!data ? (
          <div className='p-4'>
            <LoadingBlock />
          </div>
        ) : (
          <div className='space-y-4 px-4 pb-6'>
            <div className='flex flex-wrap gap-2'>
              <SeverityBadge severity={data.severity} />
              <AlertStatusBadge status={data.status} />
              <TierBadge tier={data.tier} />
              {data.mitre_techniques.map((m) => (
                <Badge key={m} variant='outline' className='font-mono'>
                  {m}
                </Badge>
              ))}
            </div>
            <div className='grid grid-cols-2 gap-2 text-sm'>
              <span className='text-muted-foreground'>{t('soc.source')}</span>
              <span className='font-mono'>
                {data.src_ip ?? data.host ?? '—'}
              </span>
              <span className='text-muted-foreground'>
                {lang === 'fr' ? 'Utilisateur' : 'User'}
              </span>
              <span className='font-mono'>{data.user ?? '—'}</span>
              <span className='text-muted-foreground'>
                {t('soc.occurrences')}
              </span>
              <span>{data.occurrences}</span>
              <span className='text-muted-foreground'>{t('soc.lastSeen')}</span>
              <span>{formatDate(data.last_seen, lang)}</span>
            </div>
            {actionable && (
              <div className='space-y-2 rounded-md border p-3'>
                <div className='flex flex-wrap gap-2'>
                  {data.status === 'new' && (
                    <Button
                      size='sm'
                      variant='outline'
                      onClick={() => assign.mutate()}
                    >
                      <Hand /> {t('soc.take')}
                    </Button>
                  )}
                </div>
                <Label htmlFor='reason'>{t('soc.reason')}</Label>
                <Textarea
                  id='reason'
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  maxLength={2000}
                />
                <div className='flex flex-wrap gap-2'>
                  <Button
                    size='sm'
                    variant='outline'
                    onClick={() => qualify.mutate('true_positive')}
                  >
                    <CheckCheck /> {t('soc.alert.true_positive')}
                  </Button>
                  <Button
                    size='sm'
                    variant='outline'
                    disabled={reason.trim().length < 5}
                    onClick={() => qualify.mutate('false_positive')}
                  >
                    <ThumbsDown /> {t('soc.alert.false_positive')}
                  </Button>
                  <Button
                    size='sm'
                    variant='outline'
                    disabled={reason.trim().length < 5}
                    onClick={() => qualify.mutate('benign')}
                  >
                    <ShieldQuestion /> {t('soc.alert.benign')}
                  </Button>
                  <Button
                    size='sm'
                    onClick={() => escalate.mutate()}
                    disabled={escalate.isPending}
                  >
                    <ArrowUpRight /> {t('soc.escalate')}
                  </Button>
                </div>
              </div>
            )}
            {data.incident_id && (
              <Button
                variant='link'
                className='px-0'
                onClick={() =>
                  navigate({
                    to: '/soc/incidents/$incidentId',
                    params: { incidentId: data.incident_id! },
                  })
                }
              >
                {t('soc.incident')} →
              </Button>
            )}
            <Separator />
            <div>
              <h4 className='mb-2 text-sm font-semibold'>
                {t('soc.playbook')} — {data.playbook.title}
              </h4>
              <ol className='space-y-1 text-sm'>
                {data.playbook.steps.map((s, i) => (
                  <li key={i} className='flex gap-2'>
                    <Badge variant='secondary' className='shrink-0'>
                      {t(`soc.phase.${s.phase}` as MessageKey)}
                    </Badge>
                    <span>{s.action}</span>
                  </li>
                ))}
              </ol>
            </div>
            <div>
              <h4 className='mb-1 text-sm font-semibold'>
                {t('soc.evidence')}
              </h4>
              <CodeBlock
                value={Object.fromEntries(
                  Object.entries(data.evidence).filter(
                    ([k]) => k !== 'event_ids'
                  )
                )}
              />
            </div>
            {data.events.length > 0 && (
              <div>
                <h4 className='mb-1 text-sm font-semibold'>
                  {t('soc.events')} ({data.events.length})
                </h4>
                <div className='max-h-72 space-y-1 overflow-auto font-mono text-xs'>
                  {data.events.map((e) => (
                    <div key={e.id} className='rounded border px-2 py-1'>
                      <span className='text-muted-foreground'>
                        {formatDate(e.timestamp, lang)}
                      </span>{' '}
                      [{e.source}/{e.outcome}] {e.message}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </SheetContent>
    </Sheet>
  )
}

export function AlertsPage() {
  const { t, lang } = useI18n()
  const [openOnly, setOpenOnly] = useState(true)
  const [q, setQ] = useState('')
  const [selected, setSelected] = useState<string | null>(null)
  const { data, isLoading } = useQuery({
    queryKey: ['alerts', openOnly, q],
    queryFn: () =>
      api.soc.alerts({
        open_only: openOnly,
        q: q || undefined,
        page_size: 200,
      }),
    refetchInterval: 5000, // surveillance quasi temps réel
    placeholderData: keepPreviousData,
  })
  const rows: Alert[] = data?.items ?? []

  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle
          title={t('nav.alerts')}
          subtitle={t('soc.subtitle')}
          actions={
            <Badge variant='outline' className='gap-1 text-emerald-400'>
              <span className='size-2 animate-pulse rounded-full bg-emerald-400' />
              {t('common.live')}
            </Badge>
          }
        />
        <Section
          title={`${t('nav.alerts')} — ${t('common.total', { count: data?.total ?? 0 })}`}
        >
          <div className='mb-3 flex flex-wrap items-center gap-3'>
            <Input
              className='h-8 w-64'
              placeholder={t('common.search')}
              value={q}
              maxLength={200}
              onChange={(e) => setQ(e.target.value)}
            />
            <div className='flex items-center gap-2'>
              <Switch
                id='open'
                checked={openOnly}
                onCheckedChange={setOpenOnly}
              />
              <Label htmlFor='open'>{t('soc.openOnly')}</Label>
            </div>
          </div>
          {isLoading ? (
            <LoadingBlock rows={8} />
          ) : !rows.length ? (
            <EmptyState message={t('common.none')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('common.severity')}</TableHead>
                  <TableHead>{t('soc.alert')}</TableHead>
                  <TableHead>MITRE</TableHead>
                  <TableHead>{t('soc.source')}</TableHead>
                  <TableHead>{t('soc.occurrences')}</TableHead>
                  <TableHead>{t('soc.tier')}</TableHead>
                  <TableHead>{t('common.status')}</TableHead>
                  <TableHead>{t('soc.lastSeen')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((a) => (
                  <TableRow
                    key={a.id}
                    className={`cursor-pointer ${OPEN.includes(a.status) && a.severity === 'CRITICAL' ? 'bg-red-500/5' : ''}`}
                    onClick={() => setSelected(a.id)}
                  >
                    <TableCell>
                      <SeverityBadge severity={a.severity} />
                    </TableCell>
                    <TableCell className='max-w-md'>
                      <div className='truncate font-medium'>{a.title}</div>
                      <div className='font-mono text-xs text-muted-foreground'>
                        {a.rule_slug}
                      </div>
                    </TableCell>
                    <TableCell className='font-mono text-xs'>
                      {a.mitre_techniques.join(', ')}
                    </TableCell>
                    <TableCell className='font-mono text-xs'>
                      {a.src_ip ?? a.host ?? '—'}
                    </TableCell>
                    <TableCell>{a.occurrences}</TableCell>
                    <TableCell>
                      <TierBadge tier={a.tier} />
                    </TableCell>
                    <TableCell>
                      <AlertStatusBadge status={a.status} />
                    </TableCell>
                    <TableCell className='text-xs text-muted-foreground'>
                      {formatDate(a.last_seen, lang)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Section>
        <AlertSheet alertId={selected} onClose={() => setSelected(null)} />
      </Main>
    </>
  )
}
