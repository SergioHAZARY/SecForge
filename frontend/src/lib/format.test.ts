import { describe, expect, it } from 'vitest'
import {
  formatDuration,
  initials,
  repoName,
  riskColor,
  scanDurationMs,
  shortSha,
} from './format'

describe('format', () => {
  it('durées', () => {
    expect(formatDuration(null)).toBe('—')
    expect(formatDuration(450)).toBe('450 ms')
    expect(formatDuration(42_000)).toBe('42 s')
    expect(formatDuration(125_000)).toBe('2 min 5 s')
    expect(scanDurationMs('2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z')).toBe(
      60_000
    )
    expect(scanDurationMs(null, null)).toBeNull()
  })
  it('dépôts, SHA, initiales, couleurs de risque', () => {
    expect(repoName('https://github.com/OWASP/NodeGoat.git')).toBe(
      'OWASP/NodeGoat'
    )
    expect(repoName('not a url')).toBe('not a url')
    expect(shortSha('a'.repeat(40))).toHaveLength(10)
    expect(initials('Sergio Hazary', 'x@y.z')).toBe('SH')
    expect(initials('', 'alice.martin@corp.io')).toBe('AM')
    expect(riskColor(5)).toContain('emerald')
    expect(riskColor(90)).toContain('red')
  })
})
