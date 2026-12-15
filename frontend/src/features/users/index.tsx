import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { useAuthStore } from '@/stores/auth-store'
import { api } from '@/lib/api'
import { formatDate } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import type { User } from '@/lib/types'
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
import { Main } from '@/components/layout/main'
import {
  AppHeader,
  LoadingBlock,
  PageTitle,
  Section,
} from '@/components/secforge/common'

export function UsersPage() {
  const { t, lang } = useI18n()
  const qc = useQueryClient()
  const me = useAuthStore((s) => s.auth.user)
  const { data, isLoading } = useQuery({
    queryKey: ['users'],
    queryFn: api.users,
  })
  const update = useMutation({
    mutationFn: ({ id, patch }: { id: string; patch: Partial<User> }) =>
      api.updateUser(id, patch),
    onSuccess: () => {
      toast.success(t('users.updated'))
      qc.invalidateQueries({ queryKey: ['users'] })
    },
  })
  const prefix = lang === 'fr' ? 'N' : 'L'
  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle title={t('users.title')} />
        <Section title={t('users.title')}>
          {isLoading || !data ? (
            <LoadingBlock />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('auth.email')}</TableHead>
                  <TableHead>{t('users.role')}</TableHead>
                  <TableHead>{t('users.socLevel')}</TableHead>
                  <TableHead>{t('users.active')}</TableHead>
                  <TableHead>{t('users.lastLogin')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.map((u) => {
                  const self = u.id === me?.id
                  return (
                    <TableRow key={u.id}>
                      <TableCell>
                        <div className='font-medium'>{u.full_name || '—'}</div>
                        <div className='text-xs text-muted-foreground'>
                          {u.email}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Select
                          value={u.role}
                          disabled={self}
                          onValueChange={(v) =>
                            update.mutate({
                              id: u.id,
                              patch: { role: v as User['role'] },
                            })
                          }
                        >
                          <SelectTrigger className='h-8 w-28'>
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value='admin'>admin</SelectItem>
                            <SelectItem value='user'>user</SelectItem>
                          </SelectContent>
                        </Select>
                      </TableCell>
                      <TableCell>
                        <Select
                          value={String(u.soc_level)}
                          onValueChange={(v) =>
                            update.mutate({
                              id: u.id,
                              patch: { soc_level: Number(v) },
                            })
                          }
                        >
                          <SelectTrigger className='h-8 w-28'>
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value='0'>—</SelectItem>
                            <SelectItem value='1'>{prefix}1 · tri</SelectItem>
                            <SelectItem value='2'>
                              {prefix}2 · investigation
                            </SelectItem>
                            <SelectItem value='3'>
                              {prefix}3 · hunting
                            </SelectItem>
                          </SelectContent>
                        </Select>
                      </TableCell>
                      <TableCell>
                        <Switch
                          checked={u.is_active}
                          disabled={self}
                          onCheckedChange={(v) =>
                            update.mutate({ id: u.id, patch: { is_active: v } })
                          }
                        />
                      </TableCell>
                      <TableCell className='text-xs text-muted-foreground'>
                        {formatDate(u.last_login_at, lang)}
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          )}
        </Section>
      </Main>
    </>
  )
}
