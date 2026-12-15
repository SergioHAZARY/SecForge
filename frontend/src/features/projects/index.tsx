import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate } from '@tanstack/react-router'
import { Trash2 } from 'lucide-react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { api } from '@/lib/api'
import { SEVERITY_COLORS, formatDate, riskColor } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { Button } from '@/components/ui/button'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Main } from '@/components/layout/main'
import {
  GateBadge,
  ScanStatusBadge,
  TrendBadge,
} from '@/components/secforge/badges'
import {
  AppHeader,
  EmptyState,
  LoadingBlock,
  PageTitle,
  Section,
} from '@/components/secforge/common'
import { ScansTable, SeverityCounts } from '@/features/scans'
import { NewScanDialog } from '@/features/scans/new-scan-dialog'

export function ProjectsPage() {
  const { t, lang } = useI18n()
  const { data, isLoading } = useQuery({
    queryKey: ['projects'],
    queryFn: api.projects,
  })
  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle
          title={t('nav.projects')}
          subtitle={t('project.list')}
          actions={<NewScanDialog />}
        />
        <Section title={t('project.list')}>
          {isLoading ? (
            <LoadingBlock />
          ) : !data?.length ? (
            <EmptyState message={t('dash.empty')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('nav.projects')}</TableHead>
                  <TableHead>{t('project.lastScan')}</TableHead>
                  <TableHead>{t('scan.risk')}</TableHead>
                  <TableHead>{t('scan.gate')}</TableHead>
                  <TableHead>{t('scan.findingsCount')}</TableHead>
                  <TableHead>{t('scan.trend')}</TableHead>
                  <TableHead>{t('nav.scans')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.map((p) => (
                  <TableRow key={p.id}>
                    <TableCell>
                      <Link
                        to='/projects/$projectId'
                        params={{ projectId: p.id }}
                        className='font-medium hover:underline'
                      >
                        {p.name}
                      </Link>
                      <div className='text-xs text-muted-foreground'>
                        {p.repo_url}
                      </div>
                    </TableCell>
                    <TableCell>
                      {p.last_scan ? (
                        <div className='flex flex-col gap-1'>
                          <ScanStatusBadge status={p.last_scan.status} />
                          <span className='text-xs text-muted-foreground'>
                            {formatDate(p.last_scan.created_at, lang)}
                          </span>
                        </div>
                      ) : (
                        '—'
                      )}
                    </TableCell>
                    <TableCell className={riskColor(p.last_scan?.risk_score)}>
                      {p.last_scan?.risk_score ?? '—'}
                    </TableCell>
                    <TableCell>
                      <GateBadge gate={p.last_scan?.gate ?? null} />
                    </TableCell>
                    <TableCell>
                      {p.last_scan && (
                        <SeverityCounts counts={p.last_scan.severity_counts} />
                      )}
                    </TableCell>
                    <TableCell>
                      <TrendBadge trend={p.last_scan?.trend} />
                    </TableCell>
                    <TableCell>{p.scans_count}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Section>
      </Main>
    </>
  )
}

export function ProjectDetailPage({ projectId }: { projectId: string }) {
  const { t, lang } = useI18n()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const [confirm, setConfirm] = useState(false)
  const { data, isLoading } = useQuery({
    queryKey: ['project', projectId],
    queryFn: () => api.project(projectId),
  })
  const del = useMutation({
    mutationFn: () => api.deleteProject(projectId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['projects'] })
      navigate({ to: '/projects' })
    },
  })
  if (isLoading || !data)
    return (
      <>
        <AppHeader />
        <Main>
          <LoadingBlock rows={8} />
        </Main>
      </>
    )
  const history = data.history.map((h) => ({
    ...h,
    ...h.severity_counts,
    date: formatDate(h.created_at, lang, false),
  }))
  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle
          title={data.name}
          subtitle={data.repo_url}
          actions={
            <>
              <NewScanDialog defaultUrl={data.repo_url} />
              <Button
                variant='destructive'
                size='sm'
                onClick={() => setConfirm(true)}
              >
                <Trash2 /> {t('project.delete')}
              </Button>
            </>
          }
        />
        <div className='space-y-4'>
          <div className='grid gap-4 lg:grid-cols-2'>
            <Section title={t('project.history')}>
              <ResponsiveContainer width='100%' height={240}>
                <LineChart data={history}>
                  <CartesianGrid strokeDasharray='3 3' opacity={0.15} />
                  <XAxis dataKey='date' fontSize={11} />
                  <YAxis domain={[0, 100]} fontSize={12} />
                  <Tooltip
                    contentStyle={{
                      background: 'hsl(240 10% 8%)',
                      borderRadius: 8,
                    }}
                  />
                  <Line
                    type='monotone'
                    dataKey='risk_score'
                    stroke='#f43f5e'
                    strokeWidth={2}
                  />
                </LineChart>
              </ResponsiveContainer>
            </Section>
            <Section title={t('dash.bySeverity')}>
              <ResponsiveContainer width='100%' height={240}>
                <AreaChart data={history}>
                  <CartesianGrid strokeDasharray='3 3' opacity={0.15} />
                  <XAxis dataKey='date' fontSize={11} />
                  <YAxis allowDecimals={false} fontSize={12} />
                  <Tooltip
                    contentStyle={{
                      background: 'hsl(240 10% 8%)',
                      borderRadius: 8,
                    }}
                  />
                  {(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const).map((s) => (
                    <Area
                      key={s}
                      type='monotone'
                      dataKey={s}
                      stackId='1'
                      stroke={SEVERITY_COLORS[s]}
                      fill={SEVERITY_COLORS[s]}
                      fillOpacity={0.5}
                    />
                  ))}
                </AreaChart>
              </ResponsiveContainer>
            </Section>
          </div>
          <Section title={t('scan.list')}>
            <ScansTable scans={data.scans} />
          </Section>
        </div>
        <ConfirmDialog
          open={confirm}
          onOpenChange={setConfirm}
          title={t('project.delete')}
          desc={t('project.deleteConfirm')}
          destructive
          confirmText={t('common.confirm')}
          cancelBtnText={t('common.cancel')}
          handleConfirm={() => del.mutate()}
        />
      </Main>
    </>
  )
}
