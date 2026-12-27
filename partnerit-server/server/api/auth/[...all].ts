import { AUTH_MAX_BODY_BYTES, CLIENT_IP_HEADER } from '../../lib/constants'
import { answerTooLarge, BodyTooLarge, readLimitedBody } from '../../lib/body-limit'
import { finishDelegatedRedemption } from '../../lib/delegation-records'
import { markDeviceSeen } from '../../lib/devices'
import { carriesOauthQuery, forwardedCookies, tokenFormProblem, tokenRequestFields } from '../../lib/request-guard'

// Hands every /api/auth/* request to the authorization server.
//
// The body is read once, with a limit (AUTH_MAX_BODY_BYTES, refused with 413 before the first byte when the request declares more
// and while reading when it does not), and the request that goes on to the library is built from what was read.
//
// The rate limiter keys on the client address, so this route always sets it: the socket address, or X-Forwarded-For
// when TRUST_PROXY is on (the proxy must overwrite that header with the real client address; see README). A value
// sent by the client in our own header is discarded.
//
// After a successful token request it also records the device: a new login binds the device to the user and sets
// "first seen" (a device keeps the first user who signs in on it), a refresh moves "last seen". This runs here, around the library, so that it does not depend on
// how the provider's endpoint hands back its response. The fields are read as the library reads them (by the Content-Type), and a token
// request of any other type is refused, so the record cannot be skipped by a body that is read one way here and another way there. For the same reason a form whose
// fields are repeated or empty is refused (server/lib/request-guard.ts `tokenFormProblem`).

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
  const node = event.node
  const method = event.method.toUpperCase()
  const hasBody = method !== 'GET' && method !== 'HEAD'
  let body: Buffer | undefined
  if (hasBody) {
    try {
      body = await readLimitedBody(node.req, AUTH_MAX_BODY_BYTES)
    } catch (error) {
      if (!(error instanceof BodyTooLarge)) throw error
      await answerTooLarge(node, { error: 'request_too_large', error_description: `a request is at most ${AUTH_MAX_BODY_BYTES} bytes` })
      return
    }
  }
  const headers = new Headers()
  for (const [name, value] of Object.entries(node.req.headers)) {
    if (value === undefined || name === 'content-length' || name === 'transfer-encoding') continue
    for (const one of Array.isArray(value) ? value : [value]) headers.append(name, one)
  }
  headers.delete(CLIENT_IP_HEADER)
  headers.set(CLIENT_IP_HEADER, getRequestIP(event, { xForwardedFor: env.trustProxy }) ?? 'unknown')
  const text = body ? body.toString('utf8') : ''
  const isTokenRequest = method === 'POST' && getRequestURL(event).pathname === '/api/auth/oauth2/token'
  const fields = isTokenRequest ? tokenRequestFields(headers.get('content-type'), text) : {}
  if (!fields) {
    setResponseStatus(event, 400)
    return { error: 'invalid_request', error_description: 'a token request is application/x-www-form-urlencoded or JSON' }
  }
  // JSON has no repeated fields, and the token endpoint refuses it by its media type.
  const problem = isTokenRequest && !/^application\/([a-z0-9.+-]*\+)?json/i.test(headers.get('content-type') ?? '') ? tokenFormProblem(text) : undefined
  if (problem) {
    setResponseStatus(event, 400)
    return { error: 'invalid_request', error_description: problem }
  }
  const authorizationLogin = hasBody && carriesOauthQuery(text)
  const cookie = forwardedCookies(headers.get('cookie'), { authorizationLogin })
  if (cookie) headers.set('cookie', cookie)
  else headers.delete('cookie')

  // The authorization endpoint's own rule (a fresh login for every request) is enforced by a hook in lib/auth.ts.
  const forwarded = new Request(getRequestURL(event), { method, headers, body: hasBody ? new Uint8Array(body ?? []) : undefined })
  const response = await auth.handler(forwarded)
  if (isTokenRequest && response.status === 200 && fields.clientId && (fields.grant === 'authorization_code' || fields.grant === 'refresh_token')) {
    const newLogin = fields.grant === 'authorization_code'
    await markDeviceSeen(db, fields.clientId, newLogin, await subjectOfTokenResponse(response)).catch((error: Error) => console.error('could not record the device:', error.message))
    // A delegated code (POST /api/auth/device/delegate) redeemed: one live refresh family per core, and the grant's session goes.
    if (newLogin) await finishDelegatedRedemption(db, fields.clientId).catch((error: Error) => console.error('could not finish the delegated sign-in:', error.message))
  }
  return response
})
