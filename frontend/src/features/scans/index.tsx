import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { api } from '@/lib/api'
import {
  formatDate,
  formatDuration,
  repoName,
  riskColor,
  scanDurationMs,
  shortSha,
} from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { SEVERITIES, type Scan } from '@/lib/types'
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
  EmptyState,
  LoadingBlock,
  PageTitle,
  Section,
} from '@/components/secforge/common'
import { NewScanDialog } from './new-scan-dialog'

export function SeverityCounts({
  counts,
}: {
  counts: Scan['severity_counts']
}) {
  return (
    <div className='flex gap-1 font-mono text-xs'>
      {SEVERITIES.slice(0, 4).map((s) => (
        <span key={s} title={s} className='rounded bg-muted px-1.5 py-0.5'>
          {s[0]}:{counts?.[s] ?? 0}
        </span>
      ))}
    </div>
  )
}

export function ScansTable({ scans }: { scans: Scan[] }) {
  const { t, lang } = useI18n()
  if (!scans.length) return <EmptyState message={t('dash.empty')} />
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{t('nav.projects')}</TableHead>
          <TableHead>{t('common.status')}</TableHead>
          <TableHead>{t('scan.risk')}</TableHead>
          <TableHead>{t('scan.gate')}</TableHead>
          <TableHead>{t('scan.findingsCount')}</TableHead>
          <TableHead>{t('scan.trend')}</TableHead>
          <TableHead>{t('scan.commit')}</TableHead>
          <TableHead>{t('scan.duration')}</TableHead>
          <TableHead>{t('common.date')}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {scans.map((s) => (
          <TableRow key={s.id}>
            <TableCell>
              <Link
                to='/scans/$scanId'
                params={{ scanId: s.id }}
                className='font-medium hover:underline'
              >
                {repoName(s.repo_url)}
              </Link>
              {s.ref && (
                <span className='ms-2 font-mono text-xs text-muted-foreground'>
                  @{s.ref}
                </span>
              )}
            </TableCell>
            <TableCell>
              <ScanStatusBadge status={s.status} />
            </TableCell>
            <TableCell className={riskColor(s.risk_score)}>
              {s.risk_score ?? '—'}
              {s.risk_grade && ` (${s.risk_grade})`}
            </TableCell>
            <TableCell>
              <GateBadge gate={s.gate} />
            </TableCell>
            <TableCell>
              <SeverityCounts counts={s.severity_counts} />
            </TableCell>
            <TableCell>
              <TrendBadge trend={s.trend} />
            </TableCell>
            <TableCell className='font-mono text-xs'>
              {shortSha(s.commit_sha)}
            </TableCell>
            <TableCell>
              {formatDuration(scanDurationMs(s.started_at, s.finished_at))}
            </TableCell>
            <TableCell className='text-muted-foreground'>
              {formatDate(s.created_at, lang)}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

export function ScansPage() {
  const { t } = useI18n()
  const { data, isLoading } = useQuery({
    queryKey: ['scans'],
    queryFn: () => api.scans({ limit: 100 }),
    // Rafraîchissement tant qu'une analyse est en cours.
    refetchInterval: (q) =>
      q.state.data?.some((s) => s.status === 'queued' || s.status === 'running')
        ? 3000
        : 30_000,
  })
  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle
          title={t('nav.scans')}
          subtitle={t('scan.list')}
          actions={<NewScanDialog />}
        />
        <Section title={t('scan.list')}>
          {isLoading ? <LoadingBlock /> : <ScansTable scans={data ?? []} />}
        </Section>
      </Main>
    </>
  )
}
