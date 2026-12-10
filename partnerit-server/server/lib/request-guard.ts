// Server-side rules applied to every /api/auth/* request before it reaches the authorization server. The client of
// the authorization endpoint is the desktop application, and the threat is a local process that drives it, so none of
// these rules depends on what the client chooses to send.

/** Cookies of the browser session (the cached copy included). */
const isSessionCookie = (name: string) => name.includes('session_token') || name.includes('session_data')
/** The two-factor plugin's "trusted device" cookie, which would let a sign-in skip the TOTP step. */
const isTrustCookie = (name: string) => name.includes('trust_device')

/** Returns the Cookie header without the cookies whose name matches `drop`; undefined when none are left. */
export function stripCookies(header: string | null, drop: (name: string) => boolean): string | undefined {
  if (!header) return undefined
  const kept = header
    .split(';')
    .map((part) => part.trim())
    .filter((part) => part && !drop(part.slice(0, part.indexOf('=') < 0 ? undefined : part.indexOf('=')).trim()))
  return kept.length > 0 ? kept.join('; ') : undefined
}

export interface CookiePolicy {
  /** The request carries an `oauth_query`: a login that may finish an authorization. */
  authorizationLogin: boolean
}

/**
 * Cookie header for the forwarded request. A "trusted device" cookie is never honoured. In a request that carries an
 * `oauth_query` the browser session is not honoured either: the code may only come from a session created by the
 * password and TOTP that this very request (or the TOTP step of the same flow) completes, never from one that existed.
 */
export function forwardedCookies(header: string | null, policy: CookiePolicy): string | undefined {
  return stripCookies(header, (name) => isTrustCookie(name) || (policy.authorizationLogin && isSessionCookie(name)))
}

/**
 * True when a request body names an `oauth_query` in any encoding (the login page sends it as JSON while an
 * authorization is pending; the library reads it from the body only, but a form-encoded body must not be a way round).
 * A false positive only costs that one request its browser session cookie.
 */
export function carriesOauthQuery(text: string): boolean {
  return text.includes('oauth_query')
}
