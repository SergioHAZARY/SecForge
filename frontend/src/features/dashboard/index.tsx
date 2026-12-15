import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import {
  AlertOctagon,
  BellRing,
  FolderGit2,
  Gauge,
  ScanSearch,
  Siren,
} from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { api } from '@/lib/api'
import { SEVERITY_COLORS, formatDate, riskColor } from '@/lib/format'
import { useI18n, type MessageKey } from '@/lib/i18n'
import { CATEGORIES, SEVERITIES } from '@/lib/types'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Main } from '@/components/layout/main'
import { GateBadge, ScanStatusBadge } from '@/components/secforge/badges'
import {
  AppHeader,
  EmptyState,
  LoadingBlock,
  PageTitle,
  Section,
  StatCard,
} from '@/components/secforge/common'
import { NewScanDialog } from '@/features/scans/new-scan-dialog'

const tooltipStyle = {
  background: 'hsl(240 10% 8%)',
  border: '1px solid hsl(240 4% 20%)',
  borderRadius: 8,
}
const CATEGORY_COLORS = ['#a78bfa', '#f43f5e', '#f59e0b', '#22d3ee', '#34d399']

export function Dashboard() {
  const { t, lang } = useI18n()
  const { data, isLoading } = useQuery({
    queryKey: ['dashboard'],
    queryFn: api.dashboard,
    refetchInterval: 15_000,
  })

  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle
          title={t('dash.title')}
          subtitle={t('dash.subtitle')}
          actions={<NewScanDialog />}
        />
        {isLoading || !data ? (
          <LoadingBlock rows={8} />
        ) : (
          <div className='space-y-4'>
            <div className='grid gap-4 sm:grid-cols-2 lg:grid-cols-4'>
              <StatCard
                title={t('dash.projects')}
                value={data.projects}
                icon={FolderGit2}
              />
              <StatCard
                title={t('dash.scans')}
                value={data.scans_total}
                icon={ScanSearch}
              />
              <StatCard
                title={t('dash.avgRisk')}
                value={`${data.avg_risk}/100`}
                valueClassName={riskColor(data.avg_risk)}
                icon={Gauge}
              />
              <StatCard
                title={t('dash.openCritical')}
                value={data.open_by_severity.CRITICAL ?? 0}
                valueClassName={
                  (data.open_by_severity.CRITICAL ?? 0) > 0
                    ? 'text-red-400'
                    : 'text-emerald-400'
                }
                icon={AlertOctagon}
              />
            </div>
            {data.soc && (
              <div className='grid gap-4 sm:grid-cols-2'>
                <StatCard
                  title={`${t('dash.soc')} — ${t('dash.openAlerts')}`}
                  value={Object.values(data.soc.open_alerts).reduce(
                    (a, b) => a + b,
                    0
                  )}
                  hint={SEVERITIES.filter((s) => data.soc?.open_alerts[s])
                    .map((s) => `${s}: ${data.soc?.open_alerts[s]}`)
                    .join(' · ')}
                  icon={BellRing}
                />
                <StatCard
                  title={`${t('dash.soc')} — ${t('dash.openIncidents')}`}
                  value={data.soc.open_incidents}
                  icon={Siren}
                />
              </div>
            )}
            {data.scans_total === 0 ? (
              <Section title={t('dash.recentScans')}>
                <EmptyState message={t('dash.empty')} />
              </Section>
            ) : (
              <>
                <div className='grid gap-4 lg:grid-cols-7'>
                  <Section
                    title={t('dash.bySeverity')}
                    className='lg:col-span-4'
                  >
                    <ResponsiveContainer width='100%' height={260}>
                      <BarChart
                        data={SEVERITIES.map((s) => ({
                          name: s,
                          value: data.open_by_severity[s] ?? 0,
                        }))}
                      >
                        <CartesianGrid strokeDasharray='3 3' opacity={0.15} />
                        <XAxis dataKey='name' fontSize={12} />
                        <YAxis allowDecimals={false} fontSize={12} />
                        <Tooltip
                          contentStyle={tooltipStyle}
                          cursor={{ fill: 'rgba(255,255,255,0.04)' }}
                        />
                        <Bar dataKey='value' radius={[4, 4, 0, 0]}>
                          {SEVERITIES.map((s) => (
                            <Cell key={s} fill={SEVERITY_COLORS[s]} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </Section>
                  <Section
                    title={t('dash.byCategory')}
                    className='lg:col-span-3'
                  >
                    <ResponsiveContainer width='100%' height={260}>
                      <PieChart>
                        <Pie
                          data={CATEGORIES.map((c) => ({
                            name: t(`category.${c}` as MessageKey),
                            value: data.open_by_category[c] ?? 0,
                          }))}
                          dataKey='value'
                          nameKey='name'
                          innerRadius={55}
                          outerRadius={95}
                          paddingAngle={2}
                        >
                          {CATEGORIES.map((c, i) => (
                            <Cell key={c} fill={CATEGORY_COLORS[i]} />
                          ))}
                        </Pie>
                        <Tooltip contentStyle={tooltipStyle} />
                        <Legend verticalAlign='bottom' iconType='circle' />
                      </PieChart>
                    </ResponsiveContainer>
                  </Section>
                </div>
                <div className='grid gap-4 lg:grid-cols-2'>
                  <Section title={t('dash.riskTrend')}>
                    <ResponsiveContainer width='100%' height={240}>
                      <LineChart
                        data={data.risk_timeline.map((p) => ({
                          ...p,
                          date: formatDate(p.date, lang, false),
                        }))}
                      >
                        <CartesianGrid strokeDasharray='3 3' opacity={0.15} />
                        <XAxis dataKey='date' fontSize={11} />
                        <YAxis domain={[0, 100]} fontSize={12} />
                        <Tooltip contentStyle={tooltipStyle} />
                        <Line
                          type='monotone'
                          dataKey='risk_score'
                          stroke='#f43f5e'
                          strokeWidth={2}
                          dot={false}
                        />
                      </LineChart>
                    </ResponsiveContainer>
                  </Section>
                  <Section title={t('dash.owasp')}>
                    <ResponsiveContainer width='100%' height={240}>
                      <BarChart
                        layout='vertical'
                        data={Object.entries(data.owasp).map(([k, v]) => ({
                          name: k.split('-')[0],
                          full: k,
                          value: v,
                        }))}
                      >
                        <CartesianGrid strokeDasharray='3 3' opacity={0.15} />
                        <XAxis
                          type='number'
                          allowDecimals={false}
                          fontSize={12}
                        />
                        <YAxis
                          type='category'
                          dataKey='name'
                          width={70}
                          fontSize={11}
                        />
                        <Tooltip
                          contentStyle={tooltipStyle}
                          labelFormatter={(_, p) => p?.[0]?.payload?.full ?? ''}
                        />
                        <Bar
                          dataKey='value'
                          fill='#8b5cf6'
                          radius={[0, 4, 4, 0]}
                        />
                      </BarChart>
                    </ResponsiveContainer>
                  </Section>
                </div>
                <div className='grid gap-4 lg:grid-cols-2'>
                  <Section title={t('dash.topRisky')}>
                    <Table>
                      <TableBody>
                        {data.top_risky.map((p) => (
                          <TableRow key={p.project_id}>
                            <TableCell>
                              <Link
                                to='/projects/$projectId'
                                params={{ projectId: p.project_id }}
                                className='font-medium hover:underline'
                              >
                                {p.name}
                              </Link>
                            </TableCell>
                            <TableCell className={riskColor(p.risk_score)}>
                              {p.risk_score}/100 ({p.risk_grade})
                            </TableCell>
                            <TableCell>
                              <GateBadge gate={p.gate} />
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </Section>
                  <Section title={t('dash.recentScans')}>
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('nav.projects')}</TableHead>
                          <TableHead>{t('common.status')}</TableHead>
                          <TableHead>{t('scan.gate')}</TableHead>
                          <TableHead>{t('common.date')}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {data.recent_scans.map((s) => (
                          <TableRow key={s.id}>
                            <TableCell>
                              <Link
                                to='/scans/$scanId'
                                params={{ scanId: s.id }}
                                className='font-medium hover:underline'
                              >
                                {s.project_name}
                              </Link>
                            </TableCell>
                            <TableCell>
                              <ScanStatusBadge status={s.status} />
                            </TableCell>
                            <TableCell>
                              <GateBadge gate={s.gate} />
                            </TableCell>
                            <TableCell className='text-muted-foreground'>
                              {formatDate(s.created_at, lang)}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </Section>
                </div>
              </>
            )}
          </div>
        )}
      </Main>
    </>
  )
}
