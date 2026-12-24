// A second line of defence on the synchronisation intake: the application's secret detector is the real one, and it
// redacts before anything is queued. This check refuses a payload only when it finds one of a few obvious patterns that
// must never reach the database, so a bug or an old client cannot store them. It is deliberately small; do not grow it
// into a detector. Rule names are what is recorded, never the matched text.
//
// Rules:
//   private_key_block  a PEM header of a private key ("-----BEGIN ... PRIVATE KEY-----")
//   token_field        a field named access_token, refresh_token, id_token, bearer_token, auth_token or api_token
//                      whose value is a string of 8 or more characters that is not a redaction marker
//   bearer_value       a string containing "Bearer " followed by 20 or more token characters
//   jwt_value          a string that looks like a JSON Web Token (three base64url parts, the first two starting "eyJ")
//   nested_too_deep    a value nested deeper than the intake accepts (64 levels): it is refused, not left unchecked

const PRIVATE_KEY = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/
const TOKEN_FIELD = /^(access_token|refresh_token|id_token|bearer_token|auth_token|api_token)$/i
const BEARER_VALUE = /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}/
const JWT_VALUE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/
const REDACTION_MARKER = /^[[<(*\s]*redacted|^[*•x]+$/i
/** The intake refuses a payload nested deeper than 64 levels (server/lib/sync.ts); a value deeper than that is never looked at, so it counts as a hit. */
const MAX_DEPTH = 64

export type SecretRule = 'private_key_block' | 'token_field' | 'bearer_value' | 'jwt_value' | 'nested_too_deep'

function inString(value: string): SecretRule | null {
  if (PRIVATE_KEY.test(value)) return 'private_key_block'
  if (BEARER_VALUE.test(value)) return 'bearer_value'
  if (JWT_VALUE.test(value)) return 'jwt_value'
  return null
}

/** Returns the name of the first rule the payload breaks, or null. */
export function findSecret(value: unknown, depth = 0): SecretRule | null {
  if (typeof value === 'string') return inString(value)
  if (depth > MAX_DEPTH) return typeof value === 'object' && value !== null ? 'nested_too_deep' : null
  if (Array.isArray(value)) {
    for (const entry of value) {
      const rule = findSecret(entry, depth + 1)
      if (rule) return rule
    }
    return null
  }
  if (value && typeof value === 'object') {
    for (const [key, entry] of Object.entries(value)) {
      if (TOKEN_FIELD.test(key) && typeof entry === 'string' && entry.length >= 8 && !REDACTION_MARKER.test(entry)) return 'token_field'
      const keyRule = inString(key)
      if (keyRule) return keyRule
      const rule = findSecret(entry, depth + 1)
      if (rule) return rule
    }
  }
  return null
}
