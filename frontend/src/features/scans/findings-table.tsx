import { useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { ArrowDown, ArrowUp, Wrench, X } from 'lucide-react'
import { api } from '@/lib/api'
import { useI18n, type MessageKey } from '@/lib/i18n'
import {
  CATEGORIES,
  FINDING_STATUSES,
  SEVERITIES,
  type Finding,
} from '@/lib/types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { FindingStatusBadge, SeverityBadge } from '@/components/secforge/badges'
import { EmptyState, LoadingBlock } from '@/components/secforge/common'
import { FindingSheet } from './finding-sheet'

type Sort =
  | 'severity'
  | 'title'
  | 'file_path'
  | 'tool'
  | 'category'
  | 'status'
  | 'first_seen'
const PAGE_SIZE = 25

function SortHead({
  col,
  sort,
  order,
  onSort,
  children,
}: {
  col: Sort
  sort: Sort
  order: 'asc' | 'desc'
  onSort: (c: Sort) => void
  children: React.ReactNode
}) {
  return (
    <TableHead
      className='cursor-pointer select-none'
      onClick={() => onSort(col)}
    >
      <span className='inline-flex items-center gap-1'>
        {children}
        {sort === col &&
          (order === 'asc' ? (
            <ArrowUp className='size-3' />
          ) : (
            <ArrowDown className='size-3' />
          ))}
      </span>
    </TableHead>
  )
}

function FacetChips<T extends string>({
  values,
  selected,
  counts,
  label,
  onToggle,
}: {
  values: readonly T[]
  selected: T[]
  counts?: Record<string, number>
  label: (v: T) => string
  onToggle: (v: T) => void
}) {
  return (
    <div className='flex flex-wrap gap-1'>
      {values.map((v) => (
        <Badge
          key={v}
          variant={selected.includes(v) ? 'default' : 'outline'}
          className='cursor-pointer select-none'
          onClick={() => onToggle(v)}
          role='checkbox'
          aria-checked={selected.includes(v)}
        >
          {label(v)}
          <span className='ms-1 opacity-70'>{counts?.[v] ?? 0}</span>
        </Badge>
      ))}
    </div>
  )
}

export function FindingsTable({ scanId }: { scanId: string }) {
  const { t } = useI18n()
  const [severity, setSeverity] = useState<string[]>([])
  const [category, setCategory] = useState<string[]>([])
  const [status, setStatus] = useState<string[]>([])
  const [tool, setTool] = useState<string[]>([])
  const [q, setQ] = useState('')
  const [sort, setSort] = useState<Sort>('severity')
  const [order, setOrder] = useState<'asc' | 'desc'>('desc')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<Finding | null>(null)

  const { data, isLoading } = useQuery({
    queryKey: [
      'findings',
      scanId,
      severity,
      category,
      status,
      tool,
      q,
      sort,
      order,
      page,
    ],
    queryFn: () =>
      api.findings(scanId, {
        severity,
        category,
        status,
        tool,
        q: q || undefined,
        sort,
        order,
        page,
        page_size: PAGE_SIZE,
      }),
    placeholderData: keepPreviousData,
  })

  const toggle =
    (setter: (f: (v: string[]) => string[]) => void) => (v: string) => {
      setPage(1)
      setter((cur) =>
        cur.includes(v) ? cur.filter((x) => x !== v) : [...cur, v]
      )
    }
  const onSort = (col: Sort) => {
    if (col === sort) setOrder(order === 'asc' ? 'desc' : 'asc')
    else {
      setSort(col)
      setOrder(col === 'severity' ? 'desc' : 'asc')
    }
  }
  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1
  const filtered =
    severity.length + category.length + status.length + tool.length > 0 || q

  return (
    <div className='space-y-3'>
      <div className='flex flex-wrap items-center gap-2'>
        <Input
          value={q}
          onChange={(e) => {
            setQ(e.target.value)
            setPage(1)
          }}
          placeholder={t('common.search')}
          className='h-8 w-64'
          maxLength={200}
        />
        {filtered && (
          <Button
            variant='ghost'
            size='sm'
            onClick={() => {
              setSeverity([])
              setCategory([])
              setStatus([])
              setTool([])
              setQ('')
              setPage(1)
            }}
          >
            <X className='size-4' /> Reset
          </Button>
        )}
        <span className='ms-auto text-sm text-muted-foreground'>
          {t('common.total', { count: data?.total ?? 0 })}
        </span>
      </div>
      <div className='grid gap-2 md:grid-cols-2'>
        <FacetChips
          values={SEVERITIES}
          selected={severity as never[]}
          counts={data?.facets.severity}
          label={(v) => v}
          onToggle={toggle(setSeverity)}
        />
        <FacetChips
          values={CATEGORIES}
          selected={category as never[]}
          counts={data?.facets.category}
          label={(v) => t(`category.${v}` as MessageKey)}
          onToggle={toggle(setCategory)}
        />
        <FacetChips
          values={FINDING_STATUSES}
          selected={status as never[]}
          counts={data?.facets.status}
          label={(v) => t(`finding.status.${v}` as MessageKey)}
          onToggle={toggle(setStatus)}
        />
        <FacetChips
          values={Object.keys(data?.facets.tool ?? {}).sort()}
          selected={tool}
          counts={data?.facets.tool}
          label={(v) => v}
          onToggle={toggle(setTool)}
        />
      </div>
      {isLoading ? (
        <LoadingBlock rows={8} />
      ) : !data?.items.length ? (
        <EmptyState message={t('common.none')} />
      ) : (
        <div className='rounded-md border'>
          <Table>
            <TableHeader>
              <TableRow>
                <SortHead
                  col='severity'
                  sort={sort}
                  order={order}
                  onSort={onSort}
                >
                  {t('common.severity')}
                </SortHead>
                <SortHead col='title' sort={sort} order={order} onSort={onSort}>
                  {t('finding.title')}
                </SortHead>
                <SortHead
                  col='category'
                  sort={sort}
                  order={order}
                  onSort={onSort}
                >
                  {t('finding.category')}
                </SortHead>
                <SortHead
                  col='file_path'
                  sort={sort}
                  order={order}
                  onSort={onSort}
                >
                  {t('finding.location')}
                </SortHead>
                <SortHead col='tool' sort={sort} order={order} onSort={onSort}>
                  {t('finding.tool')}
                </SortHead>
                <SortHead
                  col='status'
                  sort={sort}
                  order={order}
                  onSort={onSort}
                >
                  {t('common.status')}
                </SortHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.items.map((f) => (
                <TableRow
                  key={f.id}
                  className='cursor-pointer'
                  onClick={() => setSelected(f)}
                >
                  <TableCell>
                    <SeverityBadge severity={f.severity} />
                  </TableCell>
                  <TableCell className='max-w-md'>
                    <div className='flex items-center gap-1 truncate font-medium'>
                      {f.fix_kind && (
                        <Wrench
                          className='size-3.5 shrink-0 text-sky-300'
                          aria-label={t('fix.available')}
                        />
                      )}
                      <span className='truncate'>{f.title}</span>
                    </div>
                    <div className='truncate text-xs text-muted-foreground'>
                      {[
                        f.cwe,
                        f.owasp_top10_2021,
                        f.package &&
                          `${f.package}@${f.installed_version ?? '?'}`,
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </div>
                  </TableCell>
                  <TableCell>
                    {t(`category.${f.category}` as MessageKey)}
                  </TableCell>
                  <TableCell className='max-w-xs truncate font-mono text-xs'>
                    {f.file_path}
                    {f.line ? `:${f.line}` : ''}
                  </TableCell>
                  <TableCell className='text-xs'>
                    {f.tools.join(', ')}
                  </TableCell>
                  <TableCell>
                    <FindingStatusBadge status={f.status} />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      <div className='flex items-center justify-end gap-2'>
        <span className='text-sm text-muted-foreground'>
          {t('common.page', { page, pages })}
        </span>
        <Button
          variant='outline'
          size='sm'
          disabled={page <= 1}
          onClick={() => setPage(page - 1)}
        >
          {t('common.previous')}
        </Button>
        <Button
          variant='outline'
          size='sm'
          disabled={page >= pages}
          onClick={() => setPage(page + 1)}
        >
          {t('common.next')}
        </Button>
      </div>
      <FindingSheet finding={selected} onClose={() => setSelected(null)} />
    </div>
  )
}
