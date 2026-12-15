import { ShieldX } from 'lucide-react'
import { socLevel, useAuthStore } from '@/stores/auth-store'
import { useI18n } from '@/lib/i18n'
import { Main } from '@/components/layout/main'
import { AppHeader } from './common'

/** Affiche le contenu uniquement si l'utilisateur a le niveau SOC requis (le backend l'impose aussi). */
export function RequireSoc({
  level,
  children,
}: {
  level: number
  children: React.ReactNode
}) {
  const user = useAuthStore((s) => s.auth.user)
  const { t } = useI18n()
  if (socLevel(user) >= level) return <>{children}</>
  return (
    <>
      <AppHeader />
      <Main>
        <div className='flex h-[60vh] flex-col items-center justify-center gap-2 text-center'>
          <ShieldX className='size-12 text-red-400' />
          <p className='text-lg font-semibold'>{t('soc.forbidden')}</p>
        </div>
      </Main>
    </>
  )
}

export function RequireAdmin({ children }: { children: React.ReactNode }) {
  const user = useAuthStore((s) => s.auth.user)
  const { t } = useI18n()
  if (user?.role === 'admin') return <>{children}</>
  return (
    <>
      <AppHeader />
      <Main>
        <p className='py-16 text-center text-lg font-semibold'>
          {t('error.forbidden')}
        </p>
      </Main>
    </>
  )
}
