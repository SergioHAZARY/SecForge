import { describe, expect, it } from 'vitest'
import { DICTIONARIES } from '@/lib/i18n'
import { isSafePrUrl } from './remediation'

describe('isSafePrUrl', () => {
  it('accepte uniquement une pull request GitHub', () => {
    expect(isSafePrUrl('https://github.com/acme/app/pull/12')).toBe(true)
    expect(isSafePrUrl('https://github.com/acme/app/pull/12/files')).toBe(false)
    expect(isSafePrUrl('javascript:alert(1)')).toBe(false)
    expect(isSafePrUrl('https://evil.example/acme/app/pull/1')).toBe(false)
    expect(isSafePrUrl(null)).toBe(false)
  })
})

describe('i18n des corrections', () => {
  it('traduit chaque statut et chaque type de correction en FR et EN', () => {
    const keys = [
      ...['queued', 'running', 'completed', 'no_changes', 'failed'].map(
        (s) => `fix.status.${s}`
      ),
      ...['npm_audit_fix', 'pip_pin', 'gha_pin', 'dependabot_cooldown'].map(
        (k) => `fix.kind.${k}`
      ),
    ]
    for (const dict of Object.values(DICTIONARIES)) {
      for (const k of keys)
        expect((dict as Record<string, string>)[k]).toBeTruthy()
    }
    expect(DICTIONARIES.fr['fix.run']).not.toBe(DICTIONARIES.en['fix.run'])
  })
})
