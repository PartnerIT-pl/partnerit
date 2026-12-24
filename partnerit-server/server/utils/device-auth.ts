import type { H3Event } from 'h3'
import { SYNC_RATE_LIMIT_REQUESTS, SYNC_RATE_LIMIT_WINDOW_SECONDS } from '../lib/constants'
import { AuthFailure, KeyCache, RateLimiter, authenticateBearer, databaseKeys, type Principal } from '../lib/resource-auth'
import type { App } from './app'

let keyCache: KeyCache | undefined
const limiter = new RateLimiter(SYNC_RATE_LIMIT_REQUESTS, SYNC_RATE_LIMIT_WINDOW_SECONDS * 1000)

/** Answers with a JSON body and a status. An error body is `{v: 1, error: <code>, message}`, the shape of the whole API (see `shaped`). */
export function reply(event: H3Event, status: number, body: Record<string, unknown>, headers: Record<string, string> = {}) {
  setResponseStatus(event, status)
  for (const [name, value] of Object.entries(headers)) setResponseHeader(event, name, value)
  return { v: 1, ...body }
}

/**
 * The application's API: the caller is a desktop application with a bearer access token (not a browser session).
 * Returns the principal, or sets the 401 / 429 answer and returns it as `answer`. A wrong or missing token gets
 * `WWW-Authenticate`; a revoked device or a disabled user gets the same status with its own `error` code, so the client
 * can tell them apart from an expired token.
 */
export async function requireDevice(event: H3Event): Promise<{ principal: Principal; app: App } | { answer: Record<string, unknown> }> {
  const app = await getApp()
  keyCache ??= new KeyCache(databaseKeys(app.db))
  try {
    const principal = await authenticateBearer(app.db, keyCache, app.env.baseUrl, getRequestHeader(event, 'authorization'))
    const wait = limiter.take(principal.deviceId)
    if (wait > 0) return { answer: reply(event, 429, { error: 'rate_limited', message: 'too many requests from this device', retry_after: wait }, { 'Retry-After': String(wait) }) }
    return { principal, app }
  } catch (error) {
    if (!(error instanceof AuthFailure)) throw error
    return { answer: refusedAnswer(event, error) }
  }
}

/** The 401 answer for a failed authentication (also for one found later, while a request was being served). */
export function refusedAnswer(event: H3Event, error: AuthFailure): Record<string, unknown> {
  const challenge = error.code === 'missing_token' ? 'Bearer realm="partnerit"' : `Bearer realm="partnerit", error="invalid_token", error_description="${error.code}"`
  return reply(event, 401, { error: error.code, message: error.message }, { 'WWW-Authenticate': challenge })
}
