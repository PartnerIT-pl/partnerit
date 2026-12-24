// The labels a device reports about itself at POST /api/auth/device/register: `name`, `host` and `account`. The route is
// public (no session), so they are untrusted text: they are length-limited, refused when they hold control characters,
// markup characters or something that looks like a secret, and shown as "reported by the device". Plain TypeScript (no
// Nuxt auto-imports).
//
// "Stored escaped" is met by refusal: a value with `<`, `>`, `&`, `"` or a backtick is not stored at all, so no stored
// label can carry markup, and the renderer (Vue) escapes the text once, as it does for every other string.
import { findSecret } from './secret-check'

export const HOST_MAX = 253 // the longest DNS name
export const ACCOUNT_MAX = 128
export const NAME_MAX = 80

export type LabelField = 'name' | 'host' | 'account'
const MAX: Record<LabelField, number> = { name: NAME_MAX, host: HOST_MAX, account: ACCOUNT_MAX }

export type LabelRule = 'empty' | 'too_long' | 'control_character' | 'markup_character' | 'secret_like'

// Control characters (C0, C1), format characters (bidirectional overrides, zero-width), line and paragraph separators.
const CONTROL = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u
const MARKUP = /[<>&"`]/
// What a value must not look like (the server's own check for private keys, bearer values and JWTs runs first):
// credentials in a URL ("user:secret@host"), "password=...", "token: ..." and the like, well-known token prefixes,
// and one unbroken run of 32 or more token characters (a hex or base64 secret; a host name has dots, an account has a short name).
const CREDENTIAL_URL = /\/\/[^/\s@]*:[^/\s@]+@/
const ASSIGNMENT = /\b(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|auth)\s*[=:]\s*\S/i
const TOKEN_PREFIX = /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{20,})/
const LONG_RUN = /[A-Za-z0-9+/_=-]{32,}/

export class LabelError extends Error {
  constructor(readonly field: LabelField, readonly rule: LabelRule) {
    super(`${field} refused: ${rule}`)
  }
}

/** The label trimmed, or null when it is absent; throws LabelError for a value that must not be stored. */
export function checkLabel(field: LabelField, value: string | undefined | null): string | null {
  if (value === undefined || value === null) return null
  if (CONTROL.test(value)) throw new LabelError(field, 'control_character')
  const text = value.trim()
  if (text.length === 0) throw new LabelError(field, 'empty')
  if ([...text].length > MAX[field]) throw new LabelError(field, 'too_long')
  if (MARKUP.test(text)) throw new LabelError(field, 'markup_character')
  if (findSecret(text) || CREDENTIAL_URL.test(text) || ASSIGNMENT.test(text) || TOKEN_PREFIX.test(text) || LONG_RUN.test(text)) {
    throw new LabelError(field, 'secret_like')
  }
  return text
}

export interface CoreContext {
  instance: string | null
  host: string | null
  account: string | null
}

/**
 * The `core` of an audit record's context as `{instance, host, account}` (each a clipped string or null), or null when
 * the record has none. The record's fixed fields are hashed, so the application carries the context in `data`
 * (`data.context.core`; `data.core` is read as well).
 */
export function coreOf(payload: unknown): CoreContext | null {
  const record = (value: unknown): Record<string, unknown> | null => (value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null)
  const data = record(record(payload)?.data)
  const core = record(record(data?.context)?.core) ?? record(data?.core)
  if (!core) return null
  const text = (value: unknown, max: number) => (typeof value === 'string' && value.length > 0 ? value.slice(0, max) : null)
  return { instance: text(core.instance, 128), host: text(core.host, HOST_MAX), account: text(core.account, ACCOUNT_MAX) }
}
