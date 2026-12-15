import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { I18nProvider } from '@/lib/i18n'
import { GateBadge, SeverityBadge, TrendBadge } from './badges'

const wrap = (ui: React.ReactNode, lang: 'fr' | 'en' = 'fr') =>
  render(<I18nProvider initial={lang}>{ui}</I18nProvider>)

describe('badges', () => {
  it('affiche la sévérité et la gate traduite', () => {
    wrap(
      <>
        <SeverityBadge severity='CRITICAL' />
        <GateBadge gate='blocked' />
      </>
    )
    expect(screen.getByText('CRITICAL')).toBeTruthy()
    expect(screen.getByText('Bloqué')).toBeTruthy()
  })
  it('affiche la tendance', () => {
    wrap(<TrendBadge trend={{ badge: 'better', new: 0, resolved: 3 }} />, 'en')
    expect(screen.getByText('Improving')).toBeTruthy()
    expect(screen.getByText('(+0 / −3)')).toBeTruthy()
  })
})
