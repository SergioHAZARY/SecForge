import { useRef } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Flame, Upload } from 'lucide-react'
import { toast } from 'sonner'
import { useAuthStore } from '@/stores/auth-store'
import { api } from '@/lib/api'
import { formatDate } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Main } from '@/components/layout/main'
import { SeverityBadge } from '@/components/secforge/badges'
import {
  AppHeader,
  EmptyState,
  LoadingBlock,
  PageTitle,
  Section,
  StatCard,
} from '@/components/secforge/common'

export function VeillePage() {
  const { t, lang } = useI18n()
  const qc = useQueryClient()
  const isAdmin = useAuthStore((s) => s.auth.user?.role === 'admin')
  const fileRef = useRef<HTMLInputElement>(null)
  const { data, isLoading } = useQuery({
    queryKey: ['veille'],
    queryFn: api.veille,
  })
  const kev = useMutation({
    mutationFn: async (file: File) => {
      if (file.size > 20 * 1024 * 1024) throw new Error('too large')
      return api.importKev(JSON.parse(await file.text()))
    },
    onSuccess: (r) => {
      toast.success(`KEV : ${r.imported}`)
      qc.invalidateQueries({ queryKey: ['veille'] })
    },
  })
  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle
          title={t('veille.title')}
          subtitle={t('veille.subtitle')}
          actions={
            isAdmin && (
              <>
                <input
                  ref={fileRef}
                  type='file'
                  accept='application/json,.json'
                  className='hidden'
                  onChange={(e) =>
                    e.target.files?.[0] && kev.mutate(e.target.files[0])
                  }
                />
                <Button
                  variant='outline'
                  onClick={() => fileRef.current?.click()}
                  disabled={kev.isPending}
                >
                  <Upload /> {t('veille.kevImport')}
                </Button>
              </>
            )
          }
        />
        {isLoading || !data ? (
          <LoadingBlock rows={8} />
        ) : (
          <div className='space-y-4'>
            <div className='grid gap-4 sm:grid-cols-3'>
              <StatCard title='CVE' value={data.total} />
              <StatCard
                title='CISA KEV'
                value={t('veille.kevMatches', { n: data.kev_matches })}
                valueClassName='text-base text-red-400'
                icon={Flame}
              />
              <StatCard
                title='Catalogue'
                value={t('veille.catalog', { n: data.kev_catalog_size })}
                valueClassName='text-base'
              />
            </div>
            <Section title={t('veille.title')}>
              {!data.items.length ? (
                <EmptyState message={t('common.none')} />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>ID</TableHead>
                      <TableHead>{t('common.severity')}</TableHead>
                      <TableHead>{t('finding.package')}</TableHead>
                      <TableHead>{t('finding.fix')}</TableHead>
                      <TableHead>{t('veille.affected')}</TableHead>
                      <TableHead>{t('finding.firstSeen')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {data.items.map((v) => (
                      <TableRow
                        key={v.id}
                        className={v.kev ? 'bg-red-500/5' : undefined}
                      >
                        <TableCell>
                          <div className='font-mono text-sm font-medium'>
                            {v.id}
                          </div>
                          <div className='max-w-sm truncate text-xs text-muted-foreground'>
                            {v.title}
                          </div>
                          {v.kev && (
                            <Badge className='mt-1 gap-1 bg-red-600 text-white'>
                              <Flame className='size-3' /> KEV{' '}
                              {v.kev.ransomware ? '· ransomware' : ''}
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell>
                          <SeverityBadge severity={v.severity} />
                        </TableCell>
                        <TableCell className='font-mono text-xs'>
                          {v.packages.join(', ')}
                        </TableCell>
                        <TableCell className='font-mono text-xs'>
                          {v.fixed_version ?? '—'}
                        </TableCell>
                        <TableCell className='text-xs'>
                          {v.projects.join(', ')}
                        </TableCell>
                        <TableCell className='text-xs text-muted-foreground'>
                          {formatDate(v.first_seen, lang, false)}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </Section>
          </div>
        )}
      </Main>
    </>
  )
}
