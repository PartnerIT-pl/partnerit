import { CLIENT_IP_HEADER } from '../../lib/constants'
import { finishDelegatedRedemption } from '../../lib/delegation-records'
import { markDeviceSeen } from '../../lib/devices'
import { carriesOauthQuery, forwardedCookies } from '../../lib/request-guard'

// Hands every /api/auth/* request to the authorization server.
//
// The rate limiter keys on the client address, so this route always sets it: the socket address, or X-Forwarded-For
// when TRUST_PROXY is on (the proxy must overwrite that header with the real client address; see README). A value
// sent by the client in our own header is discarded.
//
// After a successful token request it also records the device: a new login binds the device to the user and sets
// "first seen" (a device keeps the first user who signs in on it), a refresh moves "last seen". This runs here, around the library, so that it does not depend on
// how the provider's endpoint hands back its response.
async function tokenRequestFields(request: Request): Promise<{ clientId?: string; grant?: string }> {
  const text = await request.clone().text()
  try {
    if (text.trimStart().startsWith('{')) {
      const body = JSON.parse(text) as Record<string, unknown>
      return { clientId: String(body.client_id ?? '') || undefined, grant: String(body.grant_type ?? '') || undefined }
    }
    const form = new URLSearchParams(text)
    return { clientId: form.get('client_id') ?? undefined, grant: form.get('grant_type') ?? undefined }
  } catch {
    return {}
  }
}

/** The `sub` of the access token a token response carries (our own response, just issued; nothing is verified here). */
async function subjectOfTokenResponse(response: Response): Promise<string | undefined> {
  try {
    const token = ((await response.clone().json()) as { access_token?: unknown }).access_token
    if (typeof token !== 'string') return undefined
    const sub = (JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')) as { sub?: unknown }).sub
    return typeof sub === 'string' && sub ? sub : undefined
  } catch {
    return undefined
  }
}

export default defineEventHandler(async (event) => {
  const { auth, env, db } = await getApp()
  const request = toWebRequest(event)
  const url = new URL(request.url)
  const headers = new Headers(request.headers)
  headers.delete(CLIENT_IP_HEADER)
  headers.set(CLIENT_IP_HEADER, getRequestIP(event, { xForwardedFor: env.trustProxy }) ?? 'unknown')
  const isTokenRequest = request.method === 'POST' && url.pathname === '/api/auth/oauth2/token'
  // Read what is needed from the body before the request is rebuilt: building the new request takes over the body.
  const fields = isTokenRequest ? await tokenRequestFields(request) : {}
  const authorizationLogin = request.method !== 'GET' && request.method !== 'HEAD' && carriesOauthQuery(await request.clone().text())
  const cookie = forwardedCookies(request.headers.get('cookie'), { authorizationLogin })
  if (cookie) headers.set('cookie', cookie)
  else headers.delete('cookie')

  // The authorization endpoint's own rule (a fresh login for every request) is enforced by a hook in lib/auth.ts.
  const forwarded = new Request(request, { headers })
  const response = await auth.handler(forwarded)
  if (isTokenRequest && response.status === 200 && fields.clientId && (fields.grant === 'authorization_code' || fields.grant === 'refresh_token')) {
    const newLogin = fields.grant === 'authorization_code'
    await markDeviceSeen(db, fields.clientId, newLogin, await subjectOfTokenResponse(response)).catch((error: Error) => console.error('could not record the device:', error.message))
    // A delegated code (POST /api/auth/device/delegate) redeemed: one live refresh family per core, and the grant's session goes.
    if (newLogin) await finishDelegatedRedemption(db, fields.clientId).catch((error: Error) => console.error('could not finish the delegated sign-in:', error.message))
  }
  return response
})
