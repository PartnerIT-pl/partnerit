// The refusals of the manager and the administration API and the one answer they get: a JSON body
// `{v: 1, error: <code>, message: <short English text>}`, with `param` (the name of the parameter at fault) and
// `details` (numbers or lists that the page needs for its own sentence, for example the bounds of a range) only when
// the refusal has them. Plain TypeScript (no Nuxt auto-imports), so it can be unit-tested. server/utils/manager.ts
// (`shaped`) applies it to a handler.
import { NotFound } from './common'
import { ParamError } from './params'

export type Details = Record<string, string | number>

/** A refusal with its own code. `status` is a 4xx; a 5xx is never turned into an answer (Nitro hides its text). */
export class Refusal extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly param?: string,
    public readonly details?: Details,
  ) {
    super(message)
  }
}

export interface RefusalBody {
  v: 1
  error: string
  message: string
  param?: string
  details?: Details
}

/** The `error` code of an answer, by status, for a refusal that did not name one. */
const CODES: Record<number, string> = { 400: 'invalid_request', 401: 'unauthorized', 403: 'forbidden', 404: 'not_found', 405: 'method_not_allowed', 409: 'conflict', 422: 'invalid_request', 429: 'rate_limited' }

/**
 * Codes of the authentication library (upper case, `USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL`) that have a code of our
 * own, because a page has a sentence for them. Any other library code is passed on in lower case.
 */
const LIBRARY_CODES: Record<string, string> = {
  USER_ALREADY_EXISTS: 'email_taken',
  USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL: 'email_taken',
  YOU_CANNOT_BAN_YOURSELF: 'cannot_ban_self',
  YOU_CANNOT_REMOVE_YOURSELF: 'cannot_delete_self',
  INVALID_EMAIL: 'invalid_email',
  INVALID_ROLE_TYPE: 'invalid_roles',
  YOU_ARE_NOT_ALLOWED_TO_SET_NON_EXISTENT_VALUE: 'invalid_roles',
}

const clip = (text: string) => text.slice(0, 200)

/** A refusal thrown by the authentication library (better-call's `APIError`): `name`, a numeric `statusCode` and `body: {code, message}`. */
function libraryRefusal(error: unknown): { status: number; code: string; message: string } | null {
  if (!(error instanceof Error) || error.name !== 'APIError') return null
  const { statusCode, body } = error as Error & { statusCode?: unknown; body?: { code?: unknown; message?: unknown } }
  if (typeof statusCode !== 'number' || statusCode < 400 || statusCode >= 500) return null
  const given = typeof body?.code === 'string' && /^[A-Z][A-Z0-9_]{1,80}$/.test(body.code) ? body.code : ''
  const code = LIBRARY_CODES[given] ?? (given ? given.toLowerCase() : (CODES[statusCode] ?? 'invalid_request'))
  // The library's message is a fixed sentence of its error table; text without such a code is not passed on.
  const message = given && typeof body?.message === 'string' && body.message ? clip(body.message) : 'refused'
  return { status: statusCode, code, message }
}

/** The status and body of the answer for an error a handler threw; null for an error that is not a refusal (left to Nitro). */
export function refusalOf(error: unknown): { status: number; body: RefusalBody } | null {
  const answer = (status: number, code: string, message: string, param?: string, details?: Details) => ({
    status,
    body: { v: 1 as const, error: code, message, ...(param ? { param } : {}), ...(details ? { details } : {}) },
  })
  if (error instanceof Refusal) return answer(error.status, error.code, error.message, error.param, error.details)
  if (error instanceof ParamError) return answer(400, error.code, error.message, error.param, error.details)
  if (error instanceof NotFound) return answer(404, 'not_found', error.message)
  const library = libraryRefusal(error)
  if (library) return answer(library.status, library.code, library.message)
  // An h3 error (createError): the role check, a handler shared with another route.
  // (h3's own `isError` is a Nuxt auto-import; this file stays free of them, so it tests the same class flag.)
  const h3 = error as { constructor?: { __h3_error__?: boolean }; statusCode?: unknown; statusMessage?: string; message?: string; data?: { error?: unknown } } | null
  if (h3?.constructor?.__h3_error__ === true && typeof h3.statusCode === 'number' && h3.statusCode >= 400 && h3.statusCode < 500) {
    const named = h3.data?.error
    return answer(h3.statusCode, typeof named === 'string' ? named : (CODES[h3.statusCode] ?? 'invalid_request'), h3.message || h3.statusMessage || 'refused')
  }
  return null
}
