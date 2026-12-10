// Redirect URIs of a device: RFC 8252 section 7.3, loopback interface redirection. Only `http` on the literal loopback
// addresses 127.0.0.1 and [::1] is accepted; the port is chosen by the application at login time, so it is not stored.
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]'])

export const DEFAULT_REDIRECT_URIS = ['http://127.0.0.1/callback', 'http://[::1]/callback']

/** Returns the URI with the port removed, or `null` when it is not an acceptable loopback redirect URI. */
export function normalizeLoopbackRedirect(uri: string): string | null {
  if (uri.length > 200 || uri.includes('#')) return null
  let url: URL
  try {
    url = new URL(uri)
  } catch {
    return null
  }
  if (url.protocol !== 'http:' || !LOOPBACK_HOSTS.has(url.hostname)) return null
  if (url.username || url.password || url.search) return null
  if (!url.pathname.startsWith('/')) return null
  // Raw authority check: `new URL` accepts forms such as "127.1" and rewrites them, so compare the text as typed.
  const authority = /^http:\/\/([^/?#]*)/i.exec(uri)?.[1] ?? ''
  const host = authority.startsWith('[') ? authority.slice(0, authority.indexOf(']') + 1) : authority.split(':')[0]
  if (!host || !LOOPBACK_HOSTS.has(host.toLowerCase())) return null
  return `http://${host.toLowerCase()}${url.pathname}`
}

export function normalizeLoopbackRedirects(uris: string[]): string[] | null {
  const result: string[] = []
  for (const uri of uris) {
    const normalized = normalizeLoopbackRedirect(uri)
    if (!normalized) return null
    if (!result.includes(normalized)) result.push(normalized)
  }
  return result.length > 0 ? result : null
}
