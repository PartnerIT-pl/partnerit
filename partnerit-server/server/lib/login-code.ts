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
import { pbkdf2Sync } from 'node:crypto'

const SALT = 'partnerit-login-code-v1'
const ITERATIONS = 100_000
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'

/** The code of the authorization request with the query `query`; null when it names no client, challenge or redirect. */
export function loginCode(query: string): string | null {
  const params = new URLSearchParams(query)
  const [client, challenge, state, redirect] = ['client_id', 'code_challenge', 'state', 'redirect_uri'].map((name) => params.get(name) ?? '')
  if (!client || !challenge || !redirect) return null
  let bits = pbkdf2Sync([client, challenge, state, redirect].join('\n'), SALT, ITERATIONS, 5, 'sha256').readUIntBE(0, 5)
  let code = ''
  for (let i = 0; i < 8; i++) {
    code = ALPHABET[bits % 32] + code
    bits = Math.floor(bits / 32)
  }
  return `${code.slice(0, 4)}-${code.slice(4)}`
}
