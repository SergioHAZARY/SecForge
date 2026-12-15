import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { toast } from 'sonner'
import { useAuthStore } from '@/stores/auth-store'
import { api } from '@/lib/api'
import { useI18n, type Lang } from '@/lib/i18n'
import { useTheme } from '@/context/theme-provider'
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
import { Main } from '@/components/layout/main'
import { PasswordInput } from '@/components/password-input'
import { AppHeader, PageTitle, Section } from '@/components/secforge/common'

export function SettingsPage() {
  const { t, lang, setLang } = useI18n()
  const { theme, setTheme } = useTheme()
  const navigate = useNavigate()
  const { user, setUser, reset } = useAuthStore((s) => s.auth)
  const [name, setName] = useState(user?.full_name ?? '')
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')

  const profile = useMutation({
    mutationFn: () => api.updateMe({ full_name: name, locale: lang }),
    onSuccess: (u) => {
      setUser(u)
      toast.success(t('settings.saved'))
    },
  })
  const password = useMutation({
    mutationFn: () => api.changePassword(current, next),
    onSuccess: () => {
      toast.success(t('settings.passwordChanged'))
      reset()
      navigate({ to: '/sign-in', search: { redirect: undefined } })
    },
  })

  return (
    <>
      <AppHeader />
      <Main>
        <PageTitle title={t('settings.title')} />
        <div className='grid max-w-3xl gap-4'>
          <Section title={t('settings.profile')}>
            <form
              className='grid gap-3'
              onSubmit={(e) => {
                e.preventDefault()
                profile.mutate()
              }}
            >
              <div className='grid gap-1'>
                <Label htmlFor='email'>{t('auth.email')}</Label>
                <Input id='email' value={user?.email ?? ''} disabled />
              </div>
              <div className='grid gap-1'>
                <Label htmlFor='name'>{t('auth.fullName')}</Label>
                <Input
                  id='name'
                  value={name}
                  maxLength={120}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>
              <div className='grid gap-1'>
                <Label>{t('common.language')}</Label>
                <Select value={lang} onValueChange={(v) => setLang(v as Lang)}>
                  <SelectTrigger className='w-48'>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='fr'>Français</SelectItem>
                    <SelectItem value='en'>English</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <Button className='w-fit' disabled={profile.isPending}>
                {t('common.save')}
              </Button>
            </form>
          </Section>
          <Section title={t('settings.appearance')}>
            <div className='grid gap-1'>
              <Label>{t('settings.theme')}</Label>
              <Select
                value={theme}
                onValueChange={(v) => setTheme(v as typeof theme)}
              >
                <SelectTrigger className='w-48'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='dark'>Dark</SelectItem>
                  <SelectItem value='light'>Light</SelectItem>
                  <SelectItem value='system'>System</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </Section>
          <Section
            title={t('settings.password')}
            description={t('auth.passwordHint')}
          >
            <form
              className='grid gap-3'
              onSubmit={(e) => {
                e.preventDefault()
                password.mutate()
              }}
            >
              <div className='grid gap-1'>
                <Label htmlFor='cur'>{t('settings.currentPassword')}</Label>
                <PasswordInput
                  id='cur'
                  autoComplete='current-password'
                  value={current}
                  onChange={(e) => setCurrent(e.target.value)}
                />
              </div>
              <div className='grid gap-1'>
                <Label htmlFor='new'>{t('settings.newPassword')}</Label>
                <PasswordInput
                  id='new'
                  autoComplete='new-password'
                  value={next}
                  onChange={(e) => setNext(e.target.value)}
                />
              </div>
              <Button
                className='w-fit'
                disabled={password.isPending || next.length < 12 || !current}
              >
                {t('settings.password')}
              </Button>
            </form>
          </Section>
        </div>
      </Main>
    </>
  )
}
