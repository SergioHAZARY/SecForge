/** N'autorise que des redirections internes (anti open-redirect). */
export function safeRedirect(target: string | undefined): string {
  if (!target) return '/'
  try {
    const url = new URL(target, window.location.origin)
    if (url.origin !== window.location.origin) return '/'
    const path = `${url.pathname}${url.search}${url.hash}`
    return path.startsWith('/sign-') ? '/' : path
  } catch {
    return '/'
  }
}
