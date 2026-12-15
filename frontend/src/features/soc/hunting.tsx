import { useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Crosshair, FileUp, Upload } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { formatDate } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import type { LogEvent } from '@/lib/types'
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
  EmptyState,
  PageTitle,
  Section,
} from '@/components/secforge/common'

export function EventsTable({ events }: { events: LogEvent[] }) {
  const { lang } = useI18n()
  if (!events.length) return <EmptyState message='—' />
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Timestamp</TableHead>
          <TableHead>Source</TableHead>
          <TableHead>Category</TableHead>
          <TableHead>src_ip</TableHead>
          <TableHead>user</TableHead>
          <TableHead>outcome</TableHead>
          <TableHead>message</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {events.map((e) => (
          <TableRow key={e.id}>
            <TableCell className='text-xs whitespace-nowrap'>
              {formatDate(e.timestamp, lang)}
            </TableCell>
            <TableCell>
              <Badge variant='outline'>{e.source}</Badge>
            </TableCell>
            <TableCell className='text-xs'>{e.category}</TableCell>
            <TableCell className='font-mono text-xs'>
              {e.src_ip ?? '—'}
            </TableCell>
            <TableCell className='font-mono text-xs'>{e.user ?? '—'}</TableCell>
            <TableCell
              className={e.outcome === 'failure' ? 'text-red-400' : ''}
            >
              {e.outcome}
            </TableCell>
            <TableCell
              className='max-w-lg truncate font-mono text-xs'
              title={e.message}
            >
              {e.message}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

export function HuntingPage() {
  const { t } = useI18n()
  const [filters, setFilters] = useState({
    text: '',
    src_ip: '',
    user: '',
    host: '',
    category: '',
    outcome: '',
  })
  const [selection, setSelection] = useState('')
  const hunt = useMutation({
    mutationFn: () => {
      let sel: unknown = undefined
      if (selection.trim()) sel = JSON.parse(selection)
      const body = Object.fromEntries(
        Object.entries(filters).filter(([, v]) => v)
      )
      return api.soc.hunt({ ...body, selection: sel, limit: 500 })
    },
    onError: (e) => e instanceof SyntaxError && toast.error('JSON'),
  })
  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle title={t('soc.hunting')} subtitle={t('soc.huntDesc')} />
        <Section title={t('soc.hunting')}>
          <div className='grid gap-2 sm:grid-cols-3 lg:grid-cols-6'>
            {(Object.keys(filters) as (keyof typeof filters)[]).map((k) => (
              <Input
                key={k}
                placeholder={k}
                value={filters[k]}
                maxLength={200}
                onChange={(e) =>
                  setFilters({ ...filters, [k]: e.target.value })
                }
              />
            ))}
          </div>
          <Label className='mt-3 block'>{t('soc.selection')}</Label>
          <Textarea
            className='mt-1 font-mono text-xs'
            value={selection}
            onChange={(e) => setSelection(e.target.value)}
            spellCheck={false}
          />
          <Button
            className='mt-3'
            onClick={() => hunt.mutate()}
            disabled={hunt.isPending}
          >
            <Crosshair /> {t('soc.runHunt')}
          </Button>
        </Section>
        {hunt.data && (
          <Section
            title={t('common.total', { count: hunt.data.length })}
            className='mt-4'
          >
            <EventsTable events={hunt.data} />
          </Section>
        )}
      </Main>
    </>
  )
}

export function IngestPage() {
  const { t } = useI18n()
  const qc = useQueryClient()
  const fileRef = useRef<HTMLInputElement>(null)
  const [content, setContent] = useState('')
  const [format, setFormat] = useState('auto')
  const [host, setHost] = useState('')
  const ingest = useMutation({
    mutationFn: () => api.soc.ingest(content, format, host),
    onSuccess: (r) => {
      toast.success(
        t('soc.ingested', {
          stored: r.stored,
          alerts: r.alerts_created,
          rejected: r.rejected_lines,
        })
      )
      qc.invalidateQueries({ queryKey: ['alerts'] })
      qc.invalidateQueries({ queryKey: ['soc-metrics'] })
    },
  })
  const onFile = async (file: File) => {
    if (file.size > 9 * 1024 * 1024) return toast.error('> 9 MB')
    setContent(await file.text())
  }
  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle title={t('soc.ingest')} subtitle={t('soc.ingestDesc')} />
        <Section title={t('soc.ingest')}>
          <div className='grid gap-3'>
            <div className='flex flex-wrap gap-2'>
              <Select value={format} onValueChange={setFormat}>
                <SelectTrigger className='w-40'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {[
                    'auto',
                    'auth',
                    'apache',
                    'nginx',
                    'firewall',
                    'sysmon',
                    'json',
                  ].map((f) => (
                    <SelectItem key={f} value={f}>
                      {f}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                className='w-56'
                placeholder={t('soc.host')}
                value={host}
                maxLength={255}
                onChange={(e) => setHost(e.target.value)}
              />
              <input
                ref={fileRef}
                type='file'
                className='hidden'
                accept='.log,.txt,.json,.jsonl'
                onChange={(e) =>
                  e.target.files?.[0] && onFile(e.target.files[0])
                }
              />
              <Button
                variant='outline'
                onClick={() => fileRef.current?.click()}
              >
                <FileUp /> {t('soc.loadFile')}
              </Button>
            </div>
            <Textarea
              className='min-h-72 font-mono text-xs'
              placeholder='Jun 10 14:30:01 srv sshd[2101]: Failed password for root from 203.0.113.7 port 40110 ssh2'
              value={content}
              onChange={(e) => setContent(e.target.value)}
              spellCheck={false}
            />
            <Button
              className='w-fit'
              disabled={!content.trim() || ingest.isPending}
              onClick={() => ingest.mutate()}
            >
              <Upload /> {t('soc.ingest')}
            </Button>
          </div>
        </Section>
      </Main>
    </>
  )
}
