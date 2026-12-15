import { describe, expect, it } from 'vitest'
import { safeRedirect } from './redirect'

describe('safeRedirect (anti open-redirect)', () => {
  it('accepte les chemins internes', () => {
    expect(safeRedirect('/scans/abc?x=1')).toBe('/scans/abc?x=1')
    expect(safeRedirect(undefined)).toBe('/')
  })
  it('refuse les origines externes et les boucles de connexion', () => {
    expect(safeRedirect('https://evil.example/phish')).toBe('/')
    expect(safeRedirect('//evil.example/x')).toBe('/')
    expect(safeRedirect('javascript:alert(1)')).toBe('/')
    expect(safeRedirect('/sign-in')).toBe('/')
  })
})
