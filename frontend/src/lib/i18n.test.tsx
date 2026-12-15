import { act, render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { DICTIONARIES, I18nProvider, translate, useI18n } from './i18n'

describe('i18n', () => {
  it('a exactement les mêmes clés en FR et EN, sans valeur vide', () => {
    const fr = Object.keys(DICTIONARIES.fr).sort()
    const en = Object.keys(DICTIONARIES.en).sort()
    expect(en).toEqual(fr)
    for (const lang of ['fr', 'en'] as const) {
      for (const [k, v] of Object.entries(DICTIONARIES[lang]))
        expect(v.trim(), `${lang}:${k}`).not.toBe('')
    }
  })

  it('interpole les variables et garde les marqueurs inconnus', () => {
    expect(translate('fr', 'common.page', { page: 2, pages: 5 })).toBe(
      'Page 2 / 5'
    )
    expect(translate('en', 'soc.ruleHits', { hits: 3, events: 10 })).toBe(
      '3 hit(s) over 10 events'
    )
    expect(translate('en', 'common.page', { page: 1 })).toBe('Page 1 / {pages}')
  })

  it('change de langue dynamiquement', () => {
    function Probe() {
      const { t, setLang } = useI18n()
      return (
        <button type='button' onClick={() => setLang('en')}>
          {t('auth.signIn')}
        </button>
      )
    }
    render(
      <I18nProvider initial='fr'>
        <Probe />
      </I18nProvider>
    )
    expect(screen.getByRole('button').textContent).toBe('Connexion')
    act(() => screen.getByRole('button').click())
    expect(screen.getByRole('button').textContent).toBe('Sign in')
    expect(document.documentElement.lang).toBe('en')
  })
})
