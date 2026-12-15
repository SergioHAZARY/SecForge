/* Bandeau affiché pendant le réveil de l'API (hébergement gratuit avec mise en veille). */
import { Loader2, ServerOff } from 'lucide-react'
import { API_ORIGIN } from '@/lib/api'
import { openWakeWindow, useApiStatus } from '@/lib/api-wake'
import { useI18n } from '@/lib/i18n'

export function ApiWakeBanner() {
  const state = useApiStatus((s) => s.state)
  const { t } = useI18n()
  if (state === 'ok' || !API_ORIGIN) return null
  const waking = state === 'waking'
  return (
    <div
      role='status'
      aria-live='polite'
      className='fixed inset-x-0 top-0 z-[100] flex flex-wrap items-center justify-center gap-x-3 gap-y-1 border-b bg-background/95 px-4 py-2 text-sm shadow-sm backdrop-blur'
    >
      {waking ? (
        <Loader2 className='size-4 animate-spin text-primary' aria-hidden />
      ) : (
        <ServerOff className='size-4 text-destructive' aria-hidden />
      )}
      <span className='font-medium'>
        {waking ? t('api.waking') : t('api.down')}
      </span>
      {waking && (
        <span className='text-muted-foreground'>{t('api.wakingHint')}</span>
      )}
      <a
        href={`${API_ORIGIN}/healthz`}
        target='_blank'
        rel='noopener noreferrer'
        onClick={(e) => {
          // Petite fenêtre refermée automatiquement ; si le navigateur la bloque, lien classique.
          if (openWakeWindow(API_ORIGIN)) e.preventDefault()
        }}
        className='rounded-md bg-primary px-3 py-1 font-medium text-primary-foreground hover:bg-primary/90'
      >
        {t('api.openWake')}
      </a>
    </div>
  )
}
