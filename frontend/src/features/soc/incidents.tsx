import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate } from '@tanstack/react-router'
import { ArrowUpRight, Plus } from 'lucide-react'
import { api } from '@/lib/api'
import { formatDate } from '@/lib/format'
import { useI18n, type MessageKey } from '@/lib/i18n'
import type { IncidentStatus, Phase, Severity } from '@/lib/types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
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
  IncidentStatusBadge,
  SeverityBadge,
  TierBadge,
} from '@/components/secforge/badges'
import {
  AppHeader,
  EmptyState,
  LoadingBlock,
  PageTitle,
  Section,
} from '@/components/secforge/common'

const PHASES: Phase[] = [
  'identification',
  'containment',
  'eradication',
  'recovery',
  'lessons_learned',
]
const STATUSES: IncidentStatus[] = [
  'open',
  'contained',
  'eradicated',
  'recovered',
  'closed',
]

function DeclareDialog() {
  const { t } = useI18n()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const [form, setForm] = useState({
    title: '',
    description: '',
    severity: 'MEDIUM',
    playbook: 'generic',
    tlp: 'AMBER',
  })
  const playbooks = useQuery({
    queryKey: ['playbooks'],
    queryFn: api.soc.playbooks,
    enabled: open,
  })
  const declare = useMutation({
    mutationFn: () => api.soc.declare(form),
    onSuccess: (inc) => {
      setOpen(false)
      navigate({
        to: '/soc/incidents/$incidentId',
        params: { incidentId: inc.id },
      })
    },
  })
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button>
          <Plus /> {t('soc.declare')}
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('soc.declare')}</DialogTitle>
          <DialogDescription>{t('soc.declareDesc')}</DialogDescription>
        </DialogHeader>
        <div className='grid gap-3'>
          <Input
            placeholder='Titre / Title'
            maxLength={300}
            value={form.title}
            onChange={(e) => setForm({ ...form, title: e.target.value })}
          />
          <Textarea
            placeholder='Description'
            maxLength={10000}
            value={form.description}
            onChange={(e) => setForm({ ...form, description: e.target.value })}
          />
          <div className='grid grid-cols-3 gap-2'>
            <Select
              value={form.severity}
              onValueChange={(v) => setForm({ ...form, severity: v })}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((s) => (
                  <SelectItem key={s} value={s}>
                    {s}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select
              value={form.playbook}
              onValueChange={(v) => setForm({ ...form, playbook: v })}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(
                  playbooks.data ?? [{ name: 'generic', title: 'generic' }]
                ).map((p) => (
                  <SelectItem key={p.name} value={p.name}>
                    {p.title}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select
              value={form.tlp}
              onValueChange={(v) => setForm({ ...form, tlp: v })}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {['CLEAR', 'GREEN', 'AMBER', 'AMBER+STRICT', 'RED'].map((s) => (
                  <SelectItem key={s} value={s}>
                    TLP:{s}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>
        <DialogFooter>
          <Button
            disabled={form.title.trim().length < 3 || declare.isPending}
            onClick={() => declare.mutate()}
          >
            {t('soc.declare')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function IncidentsPage() {
  const { t, lang } = useI18n()
  const { data, isLoading } = useQuery({
    queryKey: ['incidents'],
    queryFn: () => api.soc.incidents(),
    refetchInterval: 10_000,
  })
  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle
          title={t('nav.incidents')}
          subtitle={t('soc.subtitle')}
          actions={<DeclareDialog />}
        />
        <Section title={t('soc.incidents')}>
          {isLoading ? (
            <LoadingBlock />
          ) : !data?.length ? (
            <EmptyState message={t('common.none')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('common.severity')}</TableHead>
                  <TableHead>{t('soc.incident')}</TableHead>
                  <TableHead>{t('soc.phase')}</TableHead>
                  <TableHead>{t('soc.tier')}</TableHead>
                  <TableHead>{t('common.status')}</TableHead>
                  <TableHead>{t('common.date')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.map((i) => (
                  <TableRow key={i.id}>
                    <TableCell>
                      <SeverityBadge severity={i.severity} />
                    </TableCell>
                    <TableCell>
                      <Link
                        to='/soc/incidents/$incidentId'
                        params={{ incidentId: i.id }}
                        className='font-medium hover:underline'
                      >
                        {i.title}
                      </Link>
                      <div className='text-xs text-muted-foreground'>
                        TLP:{i.tlp} ·{' '}
                        {i.detection_source === 'manual' ? 'FN' : 'alert'} ·{' '}
                        {i.mitre_techniques.join(', ')}
                      </div>
                    </TableCell>
                    <TableCell>
                      {t(`soc.phase.${i.phase}` as MessageKey)}
                    </TableCell>
                    <TableCell>
                      <TierBadge tier={i.tier} />
                    </TableCell>
                    <TableCell>
                      <IncidentStatusBadge status={i.status} />
                    </TableCell>
                    <TableCell className='text-xs text-muted-foreground'>
                      {formatDate(i.created_at, lang)}
                    </TableCell>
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

export function IncidentDetailPage({ incidentId }: { incidentId: string }) {
  const { t, lang } = useI18n()
  const qc = useQueryClient()
  const { data } = useQuery({
    queryKey: ['incident', incidentId],
    queryFn: () => api.soc.incident(incidentId),
    refetchInterval: 10_000,
  })
  const [comment, setComment] = useState('')
  const [lessons, setLessons] = useState('')
  const [obs, setObs] = useState({ type: 'ip', value: '' })
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['incident', incidentId] })
    qc.invalidateQueries({ queryKey: ['incidents'] })
  }
  const update = useMutation({
    mutationFn: (d: Record<string, unknown>) =>
      api.soc.updateIncident(incidentId, d),
    onSuccess: refresh,
  })
  const toggle = useMutation({
    mutationFn: (taskId: string) => api.soc.toggleTask(incidentId, taskId),
    onSuccess: refresh,
  })
  const addComment = useMutation({
    mutationFn: () => api.soc.comment(incidentId, comment),
    onSuccess: () => {
      setComment('')
      refresh()
    },
  })
  const addObs = useMutation({
    mutationFn: () =>
      api.soc.addObservable(incidentId, { ...obs, ioc: true, note: '' }),
    onSuccess: () => {
      setObs({ ...obs, value: '' })
      refresh()
    },
  })
  const toN3 = useMutation({
    mutationFn: () => api.soc.escalateIncident(incidentId, comment || 'N3'),
    onSuccess: refresh,
  })

  if (!data)
    return (
      <>
        <AppHeader />
        <Main>
          <LoadingBlock rows={10} />
        </Main>
      </>
    )
  const closed = data.status === 'closed'
  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle
          title={data.title}
          subtitle={data.description}
          actions={
            <>
              <SeverityBadge severity={data.severity as Severity} />
              <IncidentStatusBadge status={data.status} />
              <TierBadge tier={data.tier} />
              <Badge variant='outline'>TLP:{data.tlp}</Badge>
              {data.tier < 3 && !closed && (
                <Button
                  size='sm'
                  variant='outline'
                  onClick={() => toN3.mutate()}
                >
                  <ArrowUpRight /> {t('soc.escalateN3')}
                </Button>
              )}
            </>
          }
        />
        <div className='mb-4 flex gap-1 overflow-x-auto'>
          {PHASES.map((p) => (
            <div
              key={p}
              className={`flex-1 rounded px-3 py-2 text-center text-xs font-medium ${p === data.phase ? 'bg-primary text-primary-foreground' : PHASES.indexOf(p) < PHASES.indexOf(data.phase) ? 'bg-emerald-500/20 text-emerald-300' : 'bg-muted text-muted-foreground'}`}
            >
              {t(`soc.phase.${p}` as MessageKey)}
            </div>
          ))}
        </div>
        <div className='grid gap-4 lg:grid-cols-3'>
          <div className='space-y-4 lg:col-span-2'>
            <Section title={t('soc.tasks')}>
              <ul className='space-y-2'>
                {data.tasks.map((task) => (
                  <li key={task.id} className='flex items-start gap-2'>
                    <Checkbox
                      checked={task.done}
                      disabled={closed}
                      onCheckedChange={() => toggle.mutate(task.id)}
                      id={task.id}
                    />
                    <label
                      htmlFor={task.id}
                      className={`text-sm ${task.done ? 'text-muted-foreground line-through' : ''}`}
                    >
                      <Badge variant='secondary' className='me-2'>
                        {t(`soc.phase.${task.phase}` as MessageKey)}
                      </Badge>
                      {task.title}
                    </label>
                  </li>
                ))}
              </ul>
            </Section>
            <Section title={t('nav.alerts')}>
              {data.alerts.length === 0 ? (
                <EmptyState message='FN' />
              ) : (
                <ul className='space-y-2 text-sm'>
                  {data.alerts.map((a) => (
                    <li key={a.id} className='flex items-center gap-2'>
                      <SeverityBadge severity={a.severity} />
                      <span className='flex-1 truncate'>{a.title}</span>
                      <AlertStatusBadge status={a.status} />
                    </li>
                  ))}
                </ul>
              )}
            </Section>
            <Section title={t('soc.timeline')}>
              <ol className='relative space-y-3 border-s ps-4'>
                {data.timeline.map((e) => (
                  <li key={e.id} className='text-sm'>
                    <div className='text-xs text-muted-foreground'>
                      {formatDate(e.created_at, lang)} ·{' '}
                      <span className='font-mono'>{e.kind}</span>
                    </div>
                    <div className='whitespace-pre-wrap'>{e.message}</div>
                  </li>
                ))}
              </ol>
              {!closed && (
                <div className='mt-3 grid gap-2'>
                  <Textarea
                    placeholder={t('soc.comment')}
                    value={comment}
                    maxLength={4000}
                    onChange={(e) => setComment(e.target.value)}
                  />
                  <Button
                    size='sm'
                    className='w-fit'
                    disabled={!comment.trim()}
                    onClick={() => addComment.mutate()}
                  >
                    {t('soc.comment')}
                  </Button>
                </div>
              )}
            </Section>
          </div>
          <div className='space-y-4'>
            <Section title={t('common.status')}>
              <div className='grid gap-3'>
                <Select
                  value={data.status}
                  disabled={closed}
                  onValueChange={(v) =>
                    v !== 'closed' && update.mutate({ status: v })
                  }
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {STATUSES.filter((s) => s !== 'closed').map((s) => (
                      <SelectItem key={s} value={s}>
                        {t(`soc.incident.${s}` as MessageKey)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                {!closed ? (
                  <>
                    <Label htmlFor='lessons'>{t('soc.lessons')}</Label>
                    <Textarea
                      id='lessons'
                      value={lessons}
                      maxLength={20000}
                      onChange={(e) => setLessons(e.target.value)}
                    />
                    <Button
                      variant='destructive'
                      disabled={!lessons.trim()}
                      onClick={() =>
                        update.mutate({
                          status: 'closed',
                          lessons_learned: lessons,
                        })
                      }
                    >
                      {t('soc.incident.closed')}
                    </Button>
                  </>
                ) : (
                  <p className='text-sm whitespace-pre-wrap text-muted-foreground'>
                    {data.lessons_learned}
                  </p>
                )}
              </div>
            </Section>
            <Section title={t('soc.observables')}>
              <ul className='space-y-1 font-mono text-xs'>
                {data.observables.map((o) => (
                  <li key={o.id} className='flex gap-2'>
                    <Badge variant={o.ioc ? 'destructive' : 'secondary'}>
                      {o.type}
                    </Badge>
                    <span className='break-all'>{o.value}</span>
                  </li>
                ))}
              </ul>
              {!closed && (
                <div className='mt-3 flex gap-2'>
                  <Select
                    value={obs.type}
                    onValueChange={(v) => setObs({ ...obs, type: v })}
                  >
                    <SelectTrigger className='w-24'>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {[
                        'ip',
                        'domain',
                        'url',
                        'hash',
                        'file',
                        'user',
                        'cve',
                        'host',
                        'email',
                      ].map((x) => (
                        <SelectItem key={x} value={x}>
                          {x}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Input
                    value={obs.value}
                    maxLength={1024}
                    onChange={(e) => setObs({ ...obs, value: e.target.value })}
                  />
                  <Button
                    size='sm'
                    disabled={!obs.value.trim()}
                    onClick={() => addObs.mutate()}
                  >
                    <Plus />
                  </Button>
                </div>
              )}
            </Section>
          </div>
        </div>
      </Main>
    </>
  )
}
