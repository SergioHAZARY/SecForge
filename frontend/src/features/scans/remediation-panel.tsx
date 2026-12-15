import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ExternalLink, GitPullRequest, Loader2, Wrench } from 'lucide-react'
import { toast } from 'sonner'
import { api, apiErrorMessage } from '@/lib/api'
import { formatDate } from '@/lib/format'
import { useI18n, type MessageKey } from '@/lib/i18n'
import { isSafePrUrl, remediationsKey } from '@/lib/remediation'
import type { Remediation, RemediationStatus } from '@/lib/types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Section } from '@/components/secforge/common'

const ACTIVE: RemediationStatus[] = ['queued', 'running']

const STATUS_CLASS: Record<RemediationStatus, string> = {
  queued: 'text-sky-300',
  running: 'text-sky-300',
  completed: 'text-emerald-400',
  no_changes: 'text-muted-foreground',
  failed: 'text-red-400',
}

/** Bouton « Corriger automatiquement » : toute l'analyse, ou une sélection de findings. */
export function FixButton({
  scanId,
  findingIds,
  size = 'sm',
}: {
  scanId: string
  findingIds?: string[]
  size?: 'sm' | 'default'
}) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const mutation = useMutation({
    mutationFn: () => api.createRemediation(scanId, findingIds),
    onSuccess: () => {
      toast.success(t('fix.queued'))
      qc.invalidateQueries({ queryKey: remediationsKey(scanId) })
    },
    onError: (e) => toast.error(apiErrorMessage(e, t('error.generic'))),
  })
  return (
    <Button
      size={size}
      variant='outline'
      onClick={() => mutation.mutate()}
      disabled={mutation.isPending}
    >
      {mutation.isPending ? <Loader2 className='animate-spin' /> : <Wrench />}
      {findingIds ? t('fix.runOne') : t('fix.run')}
    </Button>
  )
}

function RemediationRow({ r }: { r: Remediation }) {
  const { t, lang } = useI18n()
  const applied = r.summary.applied?.length ?? 0
  const skipped = r.summary.skipped?.length ?? 0
  const done = !ACTIVE.includes(r.status)
  return (
    <li className='space-y-1 rounded-md border p-3 text-sm'>
      <div className='flex flex-wrap items-center gap-2'>
        <Badge variant='outline' className={STATUS_CLASS[r.status]}>
          {!done && <Loader2 className='size-3 animate-spin' />}
          {t(`fix.status.${r.status}` as MessageKey)}
        </Badge>
        <span className='text-muted-foreground'>
          {formatDate(r.created_at, lang)}
        </span>
        <span className='text-muted-foreground'>
          · {t('fix.items', { n: r.items.length })}
        </span>
        {done && r.status !== 'failed' && (
          <span className='text-muted-foreground'>
            · {t('fix.applied', { n: applied })} ·{' '}
            {t('fix.skipped', { n: skipped })}
          </span>
        )}
        {isSafePrUrl(r.pr_url) && (
          <a
            href={r.pr_url}
            target='_blank'
            rel='noopener noreferrer'
            className='ms-auto inline-flex items-center gap-1 text-primary hover:underline'
          >
            <GitPullRequest className='size-4' /> {t('fix.openPr')}
            <ExternalLink className='size-3' />
          </a>
        )}
      </div>
      {r.error && <p className='text-xs text-red-300'>{r.error}</p>}
      {(r.summary.skipped?.length ?? 0) > 0 && (
        <ul className='list-disc ps-5 text-xs text-muted-foreground'>
          {r.summary.skipped!.slice(0, 5).map((s, i) => (
            <li key={`${s.finding_id}-${i}`}>
              {t(`fix.kind.${s.kind}` as MessageKey)} : {s.reason}
            </li>
          ))}
        </ul>
      )}
    </li>
  )
}

/** Historique des corrections d'une analyse (rafraîchi tant qu'une correction est en cours). */
export function RemediationsSection({ scanId }: { scanId: string }) {
  const { t } = useI18n()
  const { data = [] } = useQuery({
    queryKey: remediationsKey(scanId),
    queryFn: () => api.remediations(scanId),
    refetchInterval: (q) =>
      q.state.data?.some((r) => ACTIVE.includes(r.status)) ? 5000 : false,
  })
  return (
    <Section
      title={t('fix.title')}
      description={t('fix.description')}
      actions={<FixButton scanId={scanId} />}
    >
      {data.length === 0 ? (
        <p className='text-sm text-muted-foreground'>{t('fix.empty')}</p>
      ) : (
        <ul className='space-y-2'>
          {data.map((r) => (
            <RemediationRow key={r.id} r={r} />
          ))}
        </ul>
      )}
    </Section>
  )
}
