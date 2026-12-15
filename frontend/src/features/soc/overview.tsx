import { useQuery } from '@tanstack/react-query'
import { BellRing, Clock, Siren, Target } from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { api } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import {
  Tooltip as UITooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/tooltip'
import { Main } from '@/components/layout/main'
import {
  AppHeader,
  LoadingBlock,
  PageTitle,
  Section,
  StatCard,
} from '@/components/secforge/common'

function pct(v: number | null): string {
  return v === null ? '—' : `${Math.round(v * 100)} %`
}

export function ConfusionMatrix({
  tp,
  fp,
  fn,
  benign,
}: {
  tp: number
  fp: number
  fn: number
  benign: number
}) {
  const { t } = useI18n()
  const cell = (label: string, value: number, cls: string) => (
    <div className={cn('rounded-md border p-4 text-center', cls)}>
      <div className='text-3xl font-bold'>{value}</div>
      <div className='text-xs text-muted-foreground'>{label}</div>
    </div>
  )
  return (
    <div className='grid grid-cols-2 gap-2'>
      {cell(t('soc.tp'), tp, 'border-emerald-500/40 bg-emerald-500/5')}
      {cell(t('soc.fp'), fp, 'border-amber-500/40 bg-amber-500/5')}
      {cell(t('soc.fn'), fn, 'border-red-500/40 bg-red-500/5')}
      {cell(t('soc.benign'), benign, 'border-slate-500/40 bg-slate-500/5')}
    </div>
  )
}

export function SocOverview() {
  const { t } = useI18n()
  const metrics = useQuery({
    queryKey: ['soc-metrics'],
    queryFn: () => api.soc.metrics(30),
    refetchInterval: 10_000,
  })
  const mitre = useQuery({ queryKey: ['soc-mitre'], queryFn: api.soc.mitre })
  const m = metrics.data

  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle
          title={t('soc.title')}
          subtitle={t('soc.subtitle')}
          actions={
            <Badge variant='outline' className='gap-1 text-emerald-400'>
              <span className='size-2 animate-pulse rounded-full bg-emerald-400' />
              {t('common.live')}
            </Badge>
          }
        />
        {!m ? (
          <LoadingBlock rows={8} />
        ) : (
          <div className='space-y-4'>
            <div className='grid gap-4 sm:grid-cols-2 lg:grid-cols-4'>
              <StatCard
                title={t('dash.openAlerts')}
                value={(m.by_status.new ?? 0) + (m.by_status.in_progress ?? 0)}
                icon={BellRing}
                hint={`${m.alerts_total} / 30 j`}
              />
              <StatCard
                title={t('dash.openIncidents')}
                value={m.incidents_open}
                icon={Siren}
                hint={`${m.incidents_total} / 30 j`}
              />
              <StatCard
                title={t('soc.mtta')}
                value={
                  m.mtta_minutes !== null
                    ? t('soc.minutes', { n: m.mtta_minutes })
                    : '—'
                }
                icon={Clock}
              />
              <StatCard
                title={t('soc.mttr')}
                value={
                  m.mttr_minutes !== null
                    ? t('soc.minutes', { n: m.mttr_minutes })
                    : '—'
                }
                icon={Target}
              />
            </div>
            <div className='grid gap-4 lg:grid-cols-3'>
              <Section title={t('soc.confusion')}>
                <ConfusionMatrix
                  tp={m.confusion.true_positive}
                  fp={m.confusion.false_positive}
                  fn={m.confusion.false_negative}
                  benign={m.confusion.benign}
                />
                <div className='mt-3 flex justify-around text-sm'>
                  <span>
                    {t('soc.precision')} : <b>{pct(m.confusion.precision)}</b>
                  </span>
                  <span>
                    {t('soc.recall')} : <b>{pct(m.confusion.recall)}</b>
                  </span>
                </div>
              </Section>
              <Section title={t('soc.alertsPerDay')} className='lg:col-span-2'>
                <ResponsiveContainer width='100%' height={220}>
                  <BarChart
                    data={Object.entries(m.alerts_per_day).map(([day, n]) => ({
                      day: day.slice(5),
                      n,
                    }))}
                  >
                    <CartesianGrid strokeDasharray='3 3' opacity={0.15} />
                    <XAxis dataKey='day' fontSize={11} />
                    <YAxis allowDecimals={false} fontSize={12} />
                    <Tooltip
                      contentStyle={{
                        background: 'hsl(240 10% 8%)',
                        borderRadius: 8,
                      }}
                    />
                    <Bar dataKey='n' fill='#f43f5e' radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </Section>
            </div>
            <div className='grid gap-4 lg:grid-cols-3'>
              <Section title={t('soc.rulesQuality')} className='lg:col-span-2'>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('soc.rule')}</TableHead>
                      <TableHead>Total</TableHead>
                      <TableHead>VP/TP</TableHead>
                      <TableHead>FP</TableHead>
                      <TableHead>{t('soc.precision')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {m.rules.slice(0, 12).map((r) => (
                      <TableRow key={r.rule}>
                        <TableCell className='font-mono text-xs'>
                          {r.rule}{' '}
                          {r.needs_tuning && (
                            <Badge className='ms-1 bg-amber-500 text-black'>
                              {t('soc.needsTuning')}
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell>{r.total}</TableCell>
                        <TableCell>{r.tp}</TableCell>
                        <TableCell>{r.fp}</TableCell>
                        <TableCell>{pct(r.precision)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </Section>
              <Section title={t('soc.topSources')}>
                <ul className='space-y-1 font-mono text-sm'>
                  {m.top_sources.map(([ip, n]) => (
                    <li key={ip} className='flex justify-between'>
                      <span>{ip}</span>
                      <Badge variant='secondary'>{n}</Badge>
                    </li>
                  ))}
                </ul>
              </Section>
            </div>
            <Section title={t('soc.mitre')}>
              {!mitre.data ? (
                <LoadingBlock />
              ) : (
                <div className='flex gap-2 overflow-x-auto pb-2'>
                  {mitre.data.map((ta) => (
                    <div key={ta.id} className='min-w-40 flex-1 space-y-1'>
                      <div className='rounded bg-muted px-2 py-1 text-xs font-semibold'>
                        {ta.name}
                        <span className='ms-1 text-muted-foreground'>
                          {ta.covered}/{ta.techniques.length}
                        </span>
                      </div>
                      {ta.techniques.map((tech) => (
                        <UITooltip key={tech.id}>
                          <TooltipTrigger asChild>
                            <div
                              className={cn(
                                'rounded border px-2 py-1 text-[11px] leading-tight',
                                tech.alerts > 0
                                  ? 'border-red-500/60 bg-red-500/15'
                                  : tech.rules > 0
                                    ? 'border-emerald-500/40 bg-emerald-500/10'
                                    : 'border-dashed opacity-50'
                              )}
                            >
                              <span className='font-mono'>{tech.id}</span>{' '}
                              {tech.name}
                            </div>
                          </TooltipTrigger>
                          <TooltipContent>
                            {tech.rules} règle(s) · {tech.alerts} alerte(s)
                          </TooltipContent>
                        </UITooltip>
                      ))}
                    </div>
                  ))}
                </div>
              )}
            </Section>
          </div>
        )}
      </Main>
    </>
  )
}
