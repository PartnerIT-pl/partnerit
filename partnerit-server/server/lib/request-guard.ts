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

const KEY = 'oauth_query'

/** Decodes `%XX` sequences that are valid and leaves the rest as it is (unlike decodeURIComponent, which throws on one bad sequence). */
const percentDecoded = (text: string) => text.replace(/%([0-9a-fA-F]{2})/g, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))
/** Decodes the `\uXXXX` and `\xXX` escapes of a JSON (or JavaScript-like) text, also the invalid ones a lenient parser might accept. */
const escapesDecoded = (text: string) =>
  text.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex: string) => String.fromCharCode(parseInt(hex, 16))).replace(/\\x([0-9a-fA-F]{2})/g, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))

/** Whether any key of a parsed JSON value, at any depth, is the key. */
function hasKey(value: unknown, depth = 0): boolean {
  if (depth > 32 || typeof value !== 'object' || value === null) return false
  if (Array.isArray(value)) return value.some((entry) => hasKey(entry, depth + 1))
  return Object.entries(value).some(([name, entry]) => name === KEY || hasKey(entry, depth + 1))
}

/**
 * True when a request body names an `oauth_query` in any spelling (the login page sends it as JSON while an
 * authorization is pending; the library reads it from the body only, but a form-encoded body must not be a way round).
 * The key is looked for after the body's escapes are decoded (`\u005f` in JSON, `%5F` in a form, both layered a few
 * times), after parsing it as JSON, and after parsing it as a form, so a spelling that a parser reads as the key is
 * found whichever parser reads it. A false positive only costs that one request its browser session cookie.
 */
export function carriesOauthQuery(text: string): boolean {
  let variant = text
  for (let round = 0; round < 4; round++) {
    if (variant.includes(KEY)) return true
    variant = percentDecoded(escapesDecoded(variant.replace(/\+/g, ' ')))
  }
  if (variant.includes(KEY)) return true
  try {
    if (hasKey(JSON.parse(text))) return true
  } catch {
    // not JSON: the checks above cover a form
  }
  for (const [name] of new URLSearchParams(text)) if (name.trim() === KEY) return true
  return false
}

/**
 * The `client_id` and `grant_type` of a token request, read as the authorization server reads the body: by the Content-Type,
 * JSON or an urlencoded form, and the last of a repeated field winning. Undefined for any other Content-Type (a token
 * request is one of the two; the route refuses the rest), so that what the route records is never read differently from
 * what the library acts on.
 */
export function tokenRequestFields(contentType: string | null | undefined, text: string): { clientId?: string; grant?: string } | undefined {
  const type = (contentType ?? '').toLowerCase()
  const field = (value: unknown) => (typeof value === 'string' && value ? value : undefined)
  if (/^application\/([a-z0-9.+-]*\+)?json/.test(type)) {
    try {
      const body = JSON.parse(text) as unknown
      const object = typeof body === 'object' && body !== null && !Array.isArray(body) ? (body as Record<string, unknown>) : {}
      return { clientId: field(object.client_id), grant: field(object.grant_type) }
    } catch {
      return {}
    }
  }
  if (type.includes('application/x-www-form-urlencoded')) {
    const last: Record<string, string> = {}
    for (const [name, value] of new URLSearchParams(text)) last[name] = value
    return { clientId: field(last.client_id), grant: field(last.grant_type) }
  }
  return undefined
}

/** The fields that decide what a token request spends and for which device. */
const DECISIVE = ['client_id', 'grant_type', 'code', 'refresh_token']

/**
 * Why a form body is no token request that every reader understands alike; undefined when it is one. The authorization server reads
 * the body more than once and not always the same way: its hooks see the last of a repeated field, the client check drops empty
 * ones and a byte order mark, and the grant is trimmed late. A parameter is sent once (RFC 6749 section 3.2), except `resource`
 * (RFC 8707). The check of the device's proof does not depend on this (server/lib/auth.ts `requireDeviceProof`); what the route records does.
 */
export function tokenFormProblem(text: string): string | undefined {
  if (text.startsWith('\uFEFF')) return 'a token request must not start with a byte order mark'
  const params = new URLSearchParams(text)
  for (const name of new Set(params.keys())) if (name !== 'resource' && params.getAll(name).length > 1) return 'no parameter but resource may be repeated'
  for (const name of DECISIVE) if (params.get(name) === '') return `${name} must not be empty`
  if (!params.has('client_id')) return 'client_id is required'
  const grant = params.get('grant_type')
  return grant !== null && grant !== grant.trim() ? 'grant_type must not have spaces around it' : undefined
}
