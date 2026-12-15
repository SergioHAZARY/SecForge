/** N'accepte qu'une URL de pull request GitHub (l'API la valide déjà ; défense en profondeur). */
export function isSafePrUrl(url: string | null): url is string {
  return (
    !!url && /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/pull\/\d+$/.test(url)
  )
}

export const remediationsKey = (scanId: string) => ['remediations', scanId]
