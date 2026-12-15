import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FlaskConical, Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { useI18n } from '@/lib/i18n'
import type { DetectionRule, RuleKind } from '@/lib/types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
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
  AppHeader,
  CodeBlock,
  LoadingBlock,
  PageTitle,
  Section,
} from '@/components/secforge/common'

const EXAMPLE = {
  selection: {
    category: 'authentication',
    outcome: 'failure',
    'fields.service': 'ssh',
  },
  group_by: ['src_ip'],
  threshold: 10,
  window_seconds: 120,
}

function parseJson(text: string): Record<string, unknown> | null {
  try {
    const v = JSON.parse(text)
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null
  } catch {
    return null
  }
}

function RuleEditor() {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [form, setForm] = useState({
    slug: '',
    name: '',
    description: '',
    kind: 'threshold' as RuleKind,
    level: 'medium',
    logsource: 'authentication',
    mitre_tactic: 'TA0006',
    techniques: 'T1110',
    playbook: 'bruteforce',
    definition: JSON.stringify(EXAMPLE, null, 2),
  })
  const [testResult, setTestResult] = useState<string | null>(null)
  const def = parseJson(form.definition)
  const test = useMutation({
    mutationFn: () =>
      api.soc.testRule({
        kind: form.kind,
        definition: def,
        logsource: form.logsource,
        hours: 24 * 30,
      }),
    onSuccess: (r) =>
      setTestResult(
        `${t('soc.ruleHits', { hits: r.hits, events: r.events_evaluated })}\n${JSON.stringify(r.samples.slice(0, 3), null, 2)}`
      ),
  })
  const create = useMutation({
    mutationFn: () =>
      api.soc.createRule({
        slug: form.slug,
        name: form.name,
        description: form.description,
        kind: form.kind,
        level: form.level,
        logsource: form.logsource,
        mitre_tactic: form.mitre_tactic,
        mitre_techniques: form.techniques
          .split(',')
          .map((x) => x.trim())
          .filter(Boolean),
        playbook: form.playbook,
        definition: def,
      }),
    onSuccess: () => {
      toast.success('OK')
      setOpen(false)
      qc.invalidateQueries({ queryKey: ['rules'] })
    },
  })
  const set =
    (k: keyof typeof form) =>
    (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
      setForm({ ...form, [k]: e.target.value })

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button>
          <Plus /> {t('soc.ruleNew')}
        </Button>
      </DialogTrigger>
      <DialogContent className='max-h-[90vh] overflow-y-auto sm:max-w-2xl'>
        <DialogHeader>
          <DialogTitle>{t('soc.ruleNew')}</DialogTitle>
          <DialogDescription>
            Sigma-lite : selection / condition / group_by / threshold /
            window_seconds / distinct
          </DialogDescription>
        </DialogHeader>
        <div className='grid gap-2 sm:grid-cols-2'>
          <Input
            placeholder='slug (ex. ssh-slow-bruteforce)'
            value={form.slug}
            onChange={set('slug')}
          />
          <Input
            placeholder='Nom / Name'
            value={form.name}
            onChange={set('name')}
          />
          <Select
            value={form.kind}
            onValueChange={(v) => setForm({ ...form, kind: v as RuleKind })}
          >
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {['match', 'threshold', 'beaconing'].map((k) => (
                <SelectItem key={k} value={k}>
                  {k}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select
            value={form.level}
            onValueChange={(v) => setForm({ ...form, level: v })}
          >
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {['low', 'medium', 'high', 'critical'].map((k) => (
                <SelectItem key={k} value={k}>
                  {k}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Input
            placeholder={t('soc.logsource')}
            value={form.logsource}
            onChange={set('logsource')}
          />
          <Input
            placeholder='Tactic (TA0006)'
            value={form.mitre_tactic}
            onChange={set('mitre_tactic')}
          />
          <Input
            placeholder='Techniques (T1110, T1078)'
            value={form.techniques}
            onChange={set('techniques')}
          />
          <Input
            placeholder='playbook'
            value={form.playbook}
            onChange={set('playbook')}
          />
        </div>
        <Textarea
          placeholder='Description'
          value={form.description}
          onChange={set('description')}
        />
        <Label>{t('soc.definition')}</Label>
        <Textarea
          className='min-h-48 font-mono text-xs'
          value={form.definition}
          onChange={set('definition')}
          spellCheck={false}
        />
        {!def && <p className='text-sm text-red-400'>JSON invalide</p>}
        {testResult && <CodeBlock value={testResult} />}
        <DialogFooter className='gap-2'>
          <Button
            variant='outline'
            disabled={!def || test.isPending}
            onClick={() => test.mutate()}
          >
            <FlaskConical /> {t('soc.ruleTest')}
          </Button>
          <Button
            disabled={!def || !form.slug || !form.name || create.isPending}
            onClick={() => create.mutate()}
          >
            {t('common.save')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function RulesPage() {
  const { t } = useI18n()
  const qc = useQueryClient()
  const [show, setShow] = useState<DetectionRule | null>(null)
  const { data, isLoading } = useQuery({
    queryKey: ['rules'],
    queryFn: api.soc.rules,
  })
  const toggle = useMutation({
    mutationFn: (r: DetectionRule) =>
      api.soc.updateRule(r.id, { enabled: !r.enabled }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['rules'] }),
  })
  const del = useMutation({
    mutationFn: (id: string) => api.soc.deleteRule(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['rules'] }),
  })
  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle
          title={t('soc.rules')}
          subtitle='MITRE ATT&CK · Sigma-lite'
          actions={<RuleEditor />}
        />
        <Section title={t('soc.rules')}>
          {isLoading || !data ? (
            <LoadingBlock rows={10} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('soc.rule')}</TableHead>
                  <TableHead>{t('soc.kind')}</TableHead>
                  <TableHead>{t('soc.level')}</TableHead>
                  <TableHead>MITRE</TableHead>
                  <TableHead>{t('soc.enabled')}</TableHead>
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.map((r) => (
                  <TableRow key={r.id}>
                    <TableCell
                      className='max-w-md cursor-pointer'
                      onClick={() => setShow(r)}
                    >
                      <div className='font-medium'>{r.name}</div>
                      <div className='font-mono text-xs text-muted-foreground'>
                        {r.slug}{' '}
                        {r.builtin && (
                          <Badge variant='secondary'>{t('soc.builtin')}</Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge variant='outline'>{r.kind}</Badge>
                    </TableCell>
                    <TableCell>{r.level}</TableCell>
                    <TableCell className='font-mono text-xs'>
                      {r.mitre_tactic} · {r.mitre_techniques.join(', ')}
                    </TableCell>
                    <TableCell>
                      <Switch
                        checked={r.enabled}
                        onCheckedChange={() => toggle.mutate(r)}
                      />
                    </TableCell>
                    <TableCell>
                      {!r.builtin && (
                        <Button
                          size='icon'
                          variant='ghost'
                          onClick={() => del.mutate(r.id)}
                          aria-label='delete'
                        >
                          <Trash2 className='size-4' />
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Section>
        <Dialog open={!!show} onOpenChange={(o) => !o && setShow(null)}>
          <DialogContent className='sm:max-w-2xl'>
            <DialogHeader>
              <DialogTitle>{show?.name}</DialogTitle>
              <DialogDescription>{show?.description}</DialogDescription>
            </DialogHeader>
            {show && <CodeBlock value={show.definition} />}
          </DialogContent>
        </Dialog>
      </Main>
    </>
  )
}
