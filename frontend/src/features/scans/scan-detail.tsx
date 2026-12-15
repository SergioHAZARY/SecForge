import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate } from '@tanstack/react-router'
import {
  Boxes,
  Download,
  FileJson,
  FileText,
  FileType,
  GitCommitHorizontal,
  RefreshCw,
} from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import {
  SEVERITY_COLORS,
  formatDate,
  formatDuration,
  repoName,
  riskColor,
  scanDurationMs,
  shortSha,
} from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { SEVERITIES } from '@/lib/types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Main } from '@/components/layout/main'
import {
  GateBadge,
  ScanStatusBadge,
  TrendBadge,
} from '@/components/secforge/badges'
import {
  AppHeader,
  LoadingBlock,
  PageTitle,
  Section,
  StatCard,
} from '@/components/secforge/common'
import { FindingsTable } from './findings-table'
import { RemediationsSection } from './remediation-panel'

export function ScanDetailPage({ scanId }: { scanId: string }) {
  const { t, lang } = useI18n()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { data: scan, isLoading } = useQuery({
    queryKey: ['scan', scanId],
    queryFn: () => api.scan(scanId),
    refetchInterval: (q) =>
      q.state.data && ['queued', 'running'].includes(q.state.data.status)
        ? 2500
        : false,
  })
  const rescan = useMutation({
    mutationFn: () => api.rescan(scanId),
    onSuccess: (s) => {
      toast.success(t('scan.queued'))
      qc.invalidateQueries({ queryKey: ['scans'] })
      navigate({ to: '/scans/$scanId', params: { scanId: s.id } })
    },
  })
  const dl = (fn: () => Promise<void>) => () =>
    fn().catch(() => toast.error(t('error.generic')))

  if (isLoading || !scan)
    return (
      <>
        <AppHeader />
        <Main>
          <LoadingBlock rows={10} />
        </Main>
      </>
    )

  const done = scan.status === 'completed'
  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle
          title={repoName(scan.repo_url)}
          subtitle={scan.repo_url}
          actions={
            <>
              <ScanStatusBadge status={scan.status} />
              <Button
                variant='outline'
                size='sm'
                onClick={() => rescan.mutate()}
                disabled={rescan.isPending}
              >
                <RefreshCw /> {t('scan.rescan')}
              </Button>
              {done && (
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button size='sm'>
                      <Download /> {t('scan.exports')}
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align='end'>
                    <DropdownMenuItem
                      onClick={dl(() => api.downloadReport(scanId, 'pdf'))}
                    >
                      <FileText /> PDF
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      onClick={dl(() => api.downloadReport(scanId, 'html'))}
                    >
                      <FileType /> HTML
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      onClick={dl(() => api.downloadReport(scanId, 'json'))}
                    >
                      <FileJson /> JSON
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      onClick={dl(() => api.downloadReport(scanId, 'sarif'))}
                    >
                      <FileJson /> SARIF 2.1.0
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      onClick={dl(() => api.downloadSbom(scanId))}
                    >
                      <Boxes /> {t('scan.sbom')}
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              )}
            </>
          }
        />
        <div className='space-y-4'>
          <div className='grid gap-4 sm:grid-cols-2 lg:grid-cols-4'>
            <StatCard
              title={t('scan.risk')}
              value={scan.risk_score !== null ? `${scan.risk_score}/100` : '—'}
              hint={scan.risk_grade ? `Grade ${scan.risk_grade}` : undefined}
              valueClassName={riskColor(scan.risk_score)}
            />
            <StatCard
              title={t('scan.gate')}
              value={<GateBadge gate={scan.gate} />}
            />
            <StatCard
              title={t('scan.trend')}
              value={<TrendBadge trend={scan.trend} />}
              hint={
                done
                  ? [
                      t('scan.trend.new', { n: scan.trend.new ?? 0 }),
                      t('scan.trend.resolved', { n: scan.trend.resolved ?? 0 }),
                      t('scan.trend.persistent', {
                        n: scan.trend.persistent ?? 0,
                      }),
                    ].join(' · ')
                  : undefined
              }
            />
            <StatCard
              title={t('scan.commit')}
              value={
                <span className='flex items-center gap-1 font-mono text-base'>
                  <GitCommitHorizontal className='size-4' />
                  {shortSha(scan.commit_sha)}
                </span>
              }
              hint={`${formatDate(scan.created_at, lang)} · ${formatDuration(scanDurationMs(scan.started_at, scan.finished_at))}`}
            />
          </div>
          {scan.error && (
            <div className='rounded-md border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300'>
              <b>{t('scan.error')} :</b> {scan.error}
            </div>
          )}
          <div className='grid gap-4 lg:grid-cols-3'>
            <Section title={t('dash.bySeverity')} className='lg:col-span-1'>
              <ResponsiveContainer width='100%' height={200}>
                <BarChart
                  data={SEVERITIES.map((s) => ({
                    name: s,
                    value: scan.severity_counts[s] ?? 0,
                  }))}
                >
                  <CartesianGrid strokeDasharray='3 3' opacity={0.15} />
                  <XAxis dataKey='name' fontSize={10} />
                  <YAxis allowDecimals={false} fontSize={11} />
                  <Tooltip
                    contentStyle={{
                      background: 'hsl(240 10% 8%)',
                      borderRadius: 8,
                    }}
                  />
                  <Bar dataKey='value' radius={[4, 4, 0, 0]}>
                    {SEVERITIES.map((s) => (
                      <Cell key={s} fill={SEVERITY_COLORS[s]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
              <div className='mt-2 flex flex-wrap gap-1'>
                {scan.ecosystems.map((e) => (
                  <Badge key={e} variant='secondary'>
                    {e}
                  </Badge>
                ))}
                {scan.trend.sbom && (
                  <Badge variant='outline'>
                    {t('scan.components', { n: scan.trend.sbom.components })}
                  </Badge>
                )}
              </div>
            </Section>
            <Section title={t('scan.tools')} className='lg:col-span-2'>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('scan.tool')}</TableHead>
                    <TableHead>{t('common.status')}</TableHead>
                    <TableHead>{t('scan.findingsCount')}</TableHead>
                    <TableHead>{t('scan.duration')}</TableHead>
                    <TableHead>{t('scan.image')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {scan.tool_runs.map((r) => (
                    <TableRow key={r.tool} title={r.error ?? undefined}>
                      <TableCell className='font-mono text-xs'>
                        {r.tool}
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant='outline'
                          className={
                            r.status === 'success'
                              ? 'text-emerald-400'
                              : r.status === 'failed'
                                ? 'text-red-400'
                                : 'text-sky-300'
                          }
                        >
                          {r.status}
                        </Badge>
                      </TableCell>
                      <TableCell>{r.findings_count}</TableCell>
                      <TableCell>{formatDuration(r.duration_ms)}</TableCell>
                      <TableCell className='max-w-56 truncate font-mono text-xs text-muted-foreground'>
                        {r.image}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Section>
          </div>
          {done && <RemediationsSection scanId={scanId} />}
          {done && (
            <Section
              title={t('scan.findings')}
              actions={
                <Link
                  to='/projects/$projectId'
                  params={{ projectId: scan.project_id }}
                  className='text-sm text-primary hover:underline'
                >
                  {t('project.history')} →
                </Link>
              }
            >
              <FindingsTable scanId={scanId} />
            </Section>
          )}
        </div>
      </Main>
    </>
  )
}
