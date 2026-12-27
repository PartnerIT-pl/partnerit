// The short code the login page shows and the application that asked can show too, so that the person matches the page to
// their own window: the name of a device is chosen by the client, the code is not.
//
// Both sides derive it from what the authorization request already carries, with no new secret: the client id, the PKCE
// challenge, `state` and the redirect address, each as the decoded parameter value. A request of another process differs in at
// least one of them: it cannot use this login's challenge (the verifier stays in the core that made it), and with its own
// challenge it gets another code.
//
//   message = client_id "\n" code_challenge "\n" state "\n" redirect_uri        (UTF-8; a missing state is empty)
//   bytes   = PBKDF2-HMAC-SHA256(password = message, salt = "partnerit-login-code-v1", iterations = 100000, length = 5)
//   code    = the 40 bits, most significant first, as 8 characters of Crockford's base32
//             (0123456789ABCDEFGHJKMNPQRSTVWXYZ), shown as XXXX-XXXX
//
// The derivation is slow on purpose: a process that saw the request cannot search for a challenge of its own that gives the
// same short code while the login is open.
import { pbkdf2 } from 'node:crypto'
import { promisify } from 'node:util'

const SALT = 'partnerit-login-code-v1'
const ITERATIONS = 100_000
const derive = promisify(pbkdf2)
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'

/** The codes of the latest requests, so that loading the page of one request again and again derives its code once. */
const KEPT = 200
const known = new Map<string, Promise<string>>()

/**
 * The code of the authorization request with the query `query`; null when it names no client, challenge or redirect, or a value
 * holds a line break (the message separates the values with one). Derived outside the event loop.
 */
export async function loginCode(query: string): Promise<string | null> {
  const params = new URLSearchParams(query)
  const values = ['client_id', 'code_challenge', 'state', 'redirect_uri'].map((name) => params.get(name) ?? '')
  const [client, challenge, , redirect] = values
  if (!client || !challenge || !redirect || values.some((value) => value.includes('\n'))) return null
  const message = values.join('\n')
  const before = known.get(message)
  if (before) return before
  const code = derive(message, SALT, ITERATIONS, 5, 'sha256').then(encode)
  known.set(message, code)
  if (known.size > KEPT) known.delete(known.keys().next().value!)
  return code
}

function encode(bytes: Buffer): string {
  let bits = bytes.readUIntBE(0, 5)
  let code = ''
  for (let i = 0; i < 8; i++) {
    code = ALPHABET[bits % 32] + code
    bits = Math.floor(bits / 32)
  }
  return `${code.slice(0, 4)}-${code.slice(4)}`
}
