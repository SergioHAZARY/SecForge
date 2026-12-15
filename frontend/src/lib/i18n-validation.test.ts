import { describe, expect, it } from 'vitest'

describe('messages de validation', () => {
  it('suivent la langue de l’interface', async () => {
    const { z } = await import('zod')
    const { applyValidationLocale } = await import('./i18n')
    applyValidationLocale('fr')
    const fr = z.string().min(1).safeParse('').error!.issues[0].message
    applyValidationLocale('en')
    const en = z.string().min(1).safeParse('').error!.issues[0].message
    expect(en).toMatch(/Too small/)
    expect(fr).not.toMatch(/Too small/)
    expect(fr.length).toBeGreaterThan(0)
  })
})
