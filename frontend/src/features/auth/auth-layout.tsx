import { useEffect } from 'react'
import { API_ORIGIN } from '@/lib/api'
import { waitForApi } from '@/lib/api-wake'
import { SecForgeLogo, LanguageSwitch } from '@/components/secforge/common'

type AuthLayoutProps = {
  children: React.ReactNode
}

export function AuthLayout({ children }: AuthLayoutProps) {
  // Réveil anticipé de l'API pendant la saisie des identifiants (hébergement avec mise en veille).
  useEffect(() => {
    void waitForApi(API_ORIGIN)
  }, [])
  return (
    <div className='container grid h-svh max-w-none items-center justify-center'>
      <div className='absolute end-4 top-4'>
        <LanguageSwitch />
      </div>
      <div className='mx-auto flex w-full flex-col justify-center space-y-2 py-8 sm:p-8'>
        <div className='mb-4 flex items-center justify-center gap-2'>
          <SecForgeLogo />
          <h1 className='text-xl font-semibold'>SecForge</h1>
        </div>
        {children}
      </div>
    </div>
  )
}
