// The text for a refused request of the sign-in and setup flows. The authentication library answers in English with a
// stable code; the pages show the catalogue text for the codes below and the flow's general message for anything else.
// The answers do not tell a wrong password from an unknown e-mail address, and neither do the pages.

const TEXT_OF_CODE: Record<string, string> = {
  INVALID_EMAIL_OR_PASSWORD: 'login.wrongCredentials',
  INVALID_PASSWORD: 'login.wrongCredentials',
  BANNED_USER: 'login.banned',
  INVALID_CODE: 'login.wrongCode',
  INVALID_TWO_FACTOR_COOKIE: 'login.stepExpired',
  OTP_HAS_EXPIRED: 'login.wrongCode',
  TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE: 'login.tooManyCodes',
  ACCOUNT_TEMPORARILY_LOCKED: 'login.locked',
  INVALID_EMAIL: 'login.invalidEmail',
  INVALID_TOKEN: 'setup.invalidLink',
  TOKEN_EXPIRED: 'setup.invalidLink',
  PASSWORD_TOO_SHORT: 'setup.tooShort',
  PASSWORD_TOO_LONG: 'setup.tooLong',
  TOTP_ALREADY_ENABLED: 'setup.already',
}

/** The step between the password and the code ran out, or was never started in this browser. */
export const STEP_EXPIRED = 'INVALID_TWO_FACTOR_COOKIE'
/** The invitation link was used already or has expired. */
export const LINK_INVALID = 'INVALID_TOKEN'

export interface AuthRefusal {
  /** The catalogue key of the message. */
  key: string
  params: Record<string, number>
  /** The server's code, empty when it gave none. */
  code: string
}

export function authRefusal(response: Response, data: unknown, fallback: string): AuthRefusal {
  const given = (data as { code?: unknown } | null)?.code
  const code = typeof given === 'string' ? given : ''
  if (response.status === 429) {
    // The rate limit says how long to wait, in seconds.
    const seconds = Math.ceil(Number(response.headers.get('x-retry-after')))
    return seconds > 0 ? { key: 'login.tooManyWait', params: { seconds }, code } : { key: 'login.tooMany', params: {}, code }
  }
  return { key: TEXT_OF_CODE[code] ?? fallback, params: {}, code }
}

/** A refused step: the message for the visitor and the server's code. */
export class AuthError extends Error {
  code: string
  constructor(message: string, code = '') {
    super(message)
    this.code = code
  }
}

/**
 * The query of an address: everything between the first `?` and the fragment, as it was written. The signature of the
 * authorization covers the text, and a signed value may hold a `?` of its own.
 */
export const queryOf = (fullPath: string): string => /^[^?#]*\?([^#]*)/.exec(fullPath)?.[1] ?? ''
