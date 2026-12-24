// Unit check of the routes of the authentication library that a session reaches over HTTP (server/lib/auth.ts `DISABLED_PATHS`),
// through the library's own request handler, so the list of closed routes applies as it does for the server:
//  - an account without TOTP can still set it up (`enable`, then `verify-totp`), and one with TOTP gets neither the secret
//    (`get-totp-uri`) nor new backup codes (`generate-backup-codes`) for a session and a password, and cannot enrol again;
//  - no session changes the account's name (`update-user`): the name is the one the administrator gave, and the manager's
//    pages show it as the author of what the account's devices uploaded.
// The rows it creates are removed at the end. Run as `npx tsx tests/auth-routes-unit.ts` (DATABASE_URL, AUTH_SECRET and
// BASE_URL set); one PASS/FAIL line per assertion.
import { eq } from 'drizzle-orm'
import { confirmTotpEnrolment, createAccountWithPassword, startTotpEnrolment } from '../server/lib/accounts'
import { createAuth } from '../server/lib/auth'
import { createDb } from '../server/lib/db'
import { loadEnv } from '../server/lib/env'
import { twoFactor, user } from '../server/db/schema'
import { totp } from './lib/totp.mjs'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const env = loadEnv(false)
const { db, pool } = createDb(env.databaseUrl)
const auth = createAuth(db, env)

const PASSWORD = 'routes-unit-fake-password-1234'
const EMAILS = ['routes-unit-enrolled@example.invalid', 'routes-unit-new@example.invalid']
const cookiesOf = (res: Response) => res.headers.getSetCookie().map((line) => line.split(';')[0]).join('; ')
const call = async (cookie: string, path: string, body: unknown) => {
  const res = await auth.handler(new Request(`${env.baseUrl}/api/auth${path}`, { method: 'POST', headers: { 'content-type': 'application/json', cookie, origin: env.baseUrl }, body: JSON.stringify(body) }))
  return { status: res.status, text: await res.text(), cookie: cookiesOf(res) }
}
/** A full browser session: the password step, then the code. */
async function signIn(email: string, secret: string): Promise<string> {
  const first = await call('', '/sign-in/email', { email, password: PASSWORD })
  const second = await call(first.cookie, '/two-factor/verify-totp', { code: totp(secret) })
  if (second.status !== 200) throw new Error(`sign-in failed: ${second.status}`)
  return second.cookie
}

try {
  const enrolled = await createAccountWithPassword(auth, { email: EMAILS[0]!, name: 'Routes Enrolled', password: PASSWORD, roles: ['operator'] })
  const enrolment = await startTotpEnrolment(auth, EMAILS[0]!, PASSWORD)
  await confirmTotpEnrolment(auth, enrolment.headers, totp(enrolment.secret))
  const session = await signIn(EMAILS[0]!, enrolment.secret)

  // ---- an account with TOTP ----
  const uri = await call(session, '/two-factor/get-totp-uri', { password: PASSWORD })
  check(uri.status === 404 && !uri.text.includes(enrolment.secret) && !uri.text.includes('otpauth'), 'a session and the password do not read the TOTP secret', `${uri.status} ${uri.text.slice(0, 80)}`)
  const before = (await db.select().from(twoFactor).where(eq(twoFactor.userId, enrolled.id)))[0]
  const codes = await call(session, '/two-factor/generate-backup-codes', { password: PASSWORD })
  const after = (await db.select().from(twoFactor).where(eq(twoFactor.userId, enrolled.id)))[0]
  check(codes.status === 404 && !codes.text.includes('backupCodes') && before?.backupCodes === after?.backupCodes, 'a session and the password do not make new backup codes, and the stored ones stay', `${codes.status} ${codes.text.slice(0, 80)}`)
  const again = await call(session, '/two-factor/enable', { password: PASSWORD })
  check(again.status === 400 && !again.text.includes('otpauth'), 'an enrolled account cannot enrol again', `${again.status} ${again.text.slice(0, 80)}`)
  const rename = await call(session, '/update-user', { name: 'Somebody Else' })
  const [row] = await db.select({ name: user.name }).from(user).where(eq(user.id, enrolled.id))
  check(rename.status === 404 && row?.name === 'Routes Enrolled', 'a session does not change the name of its account', `${rename.status} ${row?.name}`)
  check((await call(session, '/two-factor/disable', { password: PASSWORD })).status === 404, 'the route that switches TOTP off stays closed')

  // ---- an account without TOTP can still set it up ----
  await createAccountWithPassword(auth, { email: EMAILS[1]!, name: 'Routes New', password: PASSWORD, roles: ['operator'] })
  const signed = await call('', '/sign-in/email', { email: EMAILS[1]!, password: PASSWORD })
  const enable = await call(signed.cookie, '/two-factor/enable', { password: PASSWORD })
  const enableBody = (() => { try { return JSON.parse(enable.text) as { totpURI?: string; backupCodes?: string[] } } catch { return {} } })()
  const secret = enableBody.totpURI ? (new URL(enableBody.totpURI).searchParams.get('secret') ?? '') : ''
  check(enable.status === 200 && secret.length > 0 && (enableBody.backupCodes?.length ?? 0) > 0, 'an account without TOTP gets its secret and backup codes from the setup call', `${enable.status} ${enable.text.slice(0, 80)}`)
  // A second session made with the password alone, while the account still has no second factor.
  const other = await call('', '/sign-in/email', { email: EMAILS[1]!, password: PASSWORD })
  const visible = async (cookie: string) => (await (await auth.handler(new Request(`${env.baseUrl}/api/auth/get-session`, { headers: { cookie } }))).text()).includes('"email"')
  check(await visible(other.cookie) && await visible(signed.cookie), 'before the set-up is finished both sessions made with the password are live')
  const verify = await call(signed.cookie, '/two-factor/verify-totp', { code: totp(secret) })
  const [enabled] = await db.select({ on: user.twoFactorEnabled }).from(user).where(eq(user.email, EMAILS[1]!))
  check(verify.status === 200 && enabled?.on === true, 'and the first code finishes the setup', `${verify.status} ${enabled?.on}`)
  check(!(await visible(other.cookie)) && await visible(verify.cookie), 'finishing the set-up ends the other sessions made before it; the one that finished it lives', `${await visible(other.cookie)} ${await visible(verify.cookie)}`)
} finally {
  for (const email of EMAILS) await db.delete(user).where(eq(user.email, email))
  await pool.end()
}
process.exit(fails ? 1 : 0)
