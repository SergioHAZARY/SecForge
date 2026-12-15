import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Flame, Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { formatDate } from '@/lib/format'
import { useI18n, type MessageKey } from '@/lib/i18n'
import { FINDING_STATUSES, type Finding, type FindingStatus } from '@/lib/types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Separator } from '@/components/ui/separator'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { Textarea } from '@/components/ui/textarea'
import { FindingStatusBadge, SeverityBadge } from '@/components/secforge/badges'
import { CodeBlock, LoadingBlock } from '@/components/secforge/common'
import { FixButton } from './remediation-panel'

function Field({
  label,
  children,
}: {
  label: string
  children: React.ReactNode
}) {
  return (
    <div className='grid grid-cols-3 gap-2 text-sm'>
      <span className='text-muted-foreground'>{label}</span>
      <span className='col-span-2 break-all'>{children}</span>
    </div>
  )
}

/** N'affiche un lien que s'il est en http(s) (anti « javascript: » provenant d'une sortie d'outil). */
function SafeLink({ href }: { href: string }) {
  const ok = /^https?:\/\//i.test(href)
  return ok ? (
    <a
      href={href}
      target='_blank'
      rel='noopener noreferrer nofollow'
      className='text-primary hover:underline'
    >
      {href}
    </a>
  ) : (
    <span>{href}</span>
  )
}

function TriageForm({
  id,
  initialStatus,
  initialExpires,
}: {
  id: string
  initialStatus: FindingStatus
  initialExpires: string | null
}) {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [status, setStatus] = useState<FindingStatus>(initialStatus)
  const [justification, setJustification] = useState('')
  const [expires, setExpires] = useState(
    initialExpires ? initialExpires.slice(0, 10) : ''
  )
  const mutation = useMutation({
    mutationFn: () =>
      api.triage(
        id,
        status,
        justification,
        status === 'accepted' && expires
          ? new Date(expires).toISOString()
          : null
      ),
    onSuccess: () => {
      toast.success(t('finding.updated'))
      qc.invalidateQueries({ queryKey: ['findings'] })
      qc.invalidateQueries({ queryKey: ['finding', id] })
      qc.invalidateQueries({ queryKey: ['scan'] })
    },
  })
  const needsJustification =
    status === 'false_positive' || status === 'accepted'
  return (
    <div className='space-y-3'>
      <h4 className='text-sm font-semibold'>{t('finding.triage')}</h4>
      <Select
        value={status}
        onValueChange={(v) => setStatus(v as FindingStatus)}
      >
        <SelectTrigger className='w-full'>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {FINDING_STATUSES.map((s) => (
            <SelectItem key={s} value={s}>
              {t(`finding.status.${s}` as MessageKey)}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <div className='space-y-1'>
        <Label htmlFor='justif'>{t('finding.justification')}</Label>
        <Textarea
          id='justif'
          value={justification}
          onChange={(e) => setJustification(e.target.value)}
          maxLength={2000}
        />
      </div>
      {status === 'accepted' && (
        <div className='space-y-1'>
          <Label htmlFor='expires'>{t('finding.expires')}</Label>
          <Input
            id='expires'
            type='date'
            value={expires}
            onChange={(e) => setExpires(e.target.value)}
          />
        </div>
      )}
      <Button
        onClick={() => mutation.mutate()}
        disabled={
          mutation.isPending ||
          (needsJustification && justification.trim().length < 10)
        }
      >
        {mutation.isPending && <Loader2 className='animate-spin' />}
        {t('common.save')}
      </Button>
    </div>
  )
}

export function FindingSheet({
  finding,
  onClose,
}: {
  finding: Finding | null
  onClose: () => void
}) {
  const { t, lang } = useI18n()
  const { data, isLoading } = useQuery({
    queryKey: ['finding', finding?.id],
    queryFn: () => api.finding(finding!.id),
    enabled: !!finding,
  })

  return (
    <Sheet open={!!finding} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className='w-full overflow-y-auto sm:max-w-2xl'>
        <SheetHeader>
          <SheetTitle className='pe-6'>{finding?.title}</SheetTitle>
          <SheetDescription className='font-mono text-xs break-all'>
            {finding?.rule_id}
          </SheetDescription>
        </SheetHeader>
        {isLoading || !data ? (
          <div className='p-4'>
            <LoadingBlock />
          </div>
        ) : (
          <div className='space-y-4 px-4 pb-6'>
            <div className='flex flex-wrap items-center gap-2'>
              <SeverityBadge severity={data.severity} />
              <FindingStatusBadge status={data.status} />
              <Badge variant='secondary'>
                {t(`category.${data.category}` as MessageKey)}
              </Badge>
              {data.kev && (
                <Badge className='gap-1 bg-red-600 text-white'>
                  <Flame className='size-3' /> {t('finding.kev')}
                </Badge>
              )}
            </div>
            <div className='space-y-2'>
              <Field label={t('finding.location')}>
                <code>
                  {data.file_path}
                  {data.line ? `:${data.line}` : ''}
                </code>
              </Field>
              <Field label={t('finding.tool')}>{data.tools.join(', ')}</Field>
              {data.cwe && <Field label='CWE'>{data.cwe}</Field>}
              {data.owasp_top10_2021 && (
                <Field label='OWASP'>{data.owasp_top10_2021}</Field>
              )}
              {data.package && (
                <Field label={t('finding.package')}>
                  <code>
                    {data.package} {data.installed_version}
                  </code>
                </Field>
              )}
              {data.fixed_version && (
                <Field label={t('finding.fix')}>{data.fixed_version}</Field>
              )}
              <Field label={t('finding.firstSeen')}>
                {formatDate(data.first_seen, lang)}
              </Field>
              <Field label={t('finding.fingerprint')}>
                <code className='text-xs'>
                  {data.fingerprint.slice(0, 24)}…
                </code>
              </Field>
            </div>
            {data.description && (
              <div>
                <h4 className='mb-1 text-sm font-semibold'>
                  {t('finding.description')}
                </h4>
                <p className='text-sm whitespace-pre-wrap text-muted-foreground'>
                  {data.description}
                </p>
              </div>
            )}
            {data.remediation && (
              <div className='rounded-md border border-emerald-500/30 bg-emerald-500/5 p-3'>
                <h4 className='mb-1 text-sm font-semibold text-emerald-400'>
                  {t('finding.remediation')}
                </h4>
                <p className='text-sm whitespace-pre-wrap'>
                  {data.remediation}
                </p>
              </div>
            )}
            {data.fix_kind && ['open', 'triaged'].includes(data.status) && (
              <div className='space-y-2 rounded-md border border-sky-500/30 bg-sky-500/5 p-3'>
                <h4 className='text-sm font-semibold text-sky-300'>
                  {t('fix.available')} ·{' '}
                  {t(`fix.kind.${data.fix_kind}` as MessageKey)}
                </h4>
                <p className='text-xs text-muted-foreground'>{t('fix.hint')}</p>
                <FixButton scanId={data.scan_id} findingIds={[data.id]} />
              </div>
            )}
            {data.references.length > 0 && (
              <div>
                <h4 className='mb-1 text-sm font-semibold'>
                  {t('finding.references')}
                </h4>
                <ul className='space-y-1 text-xs'>
                  {data.references.slice(0, 8).map((r) => (
                    <li key={r} className='break-all'>
                      <SafeLink href={r} />
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <Separator />
            <TriageForm
              key={`${data.id}-${data.status}`}
              id={data.id}
              initialStatus={data.status}
              initialExpires={data.expires_at}
            />
            {data.audit.length > 0 && (
              <div>
                <h4 className='mb-2 text-sm font-semibold'>
                  {t('finding.audit')}
                </h4>
                <ul className='space-y-2 text-xs'>
                  {data.audit.map((a) => (
                    <li key={a.id} className='rounded border p-2'>
                      <div className='text-muted-foreground'>
                        {formatDate(a.created_at, lang)}
                      </div>
                      <div>
                        {t(`finding.status.${a.from_status}` as MessageKey)} →{' '}
                        <b>
                          {t(`finding.status.${a.to_status}` as MessageKey)}
                        </b>
                      </div>
                      {a.justification && (
                        <div className='italic'>« {a.justification} »</div>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {data.raw != null && (
              <div>
                <h4 className='mb-1 text-sm font-semibold'>
                  {t('finding.raw')}
                </h4>
                <CodeBlock value={data.raw} />
              </div>
            )}
          </div>
        )}
      </SheetContent>
    </Sheet>
  )
}
