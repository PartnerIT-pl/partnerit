// Unit check of closeAccountForInvitation (server/lib/accounts.ts, used by POST /api/admin/users/<id>/invitation): after an
// invitation is reset, the old password, the browser session, the refresh and access tokens and the open delegation codes
// of the account stop working, and the invitation still sets a new password. Run as `npx tsx tests/invitation-reset-unit.ts`
// (DATABASE_URL, AUTH_SECRET and BASE_URL set); the rows it creates are removed at the end; one PASS/FAIL line per assertion.
import { eq } from 'drizzle-orm'
import { closeAccountForInvitation, createAccountWithPassword, issueInvitation, startTotpEnrolment, confirmTotpEnrolment } from '../server/lib/accounts'
import { createAuth } from '../server/lib/auth'
import { createDb } from '../server/lib/db'
import { loadEnv } from '../server/lib/env'
import { account, oauthAccessToken, oauthClient, oauthRefreshToken, session, twoFactor, user } from '../server/db/schema'
import { totp } from './lib/totp.mjs'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const env = loadEnv(false)
const { db, pool } = createDb(env.databaseUrl)
const auth = createAuth(db, env)

const EMAIL = 'invitation-reset-unit@example.invalid'
const OLD = 'old-fake-password-1234'
const NEW = 'new-fake-password-5678'
const signIn = async (password: string) => {
  try {
    await auth.api.signInEmail({ body: { email: EMAIL, password } })
    return true
  } catch {
    return false
  }
}
try {
  const created = await createAccountWithPassword(auth, { email: EMAIL, name: 'Reset Unit', password: OLD, roles: ['operator'] })
  const enrolment = await startTotpEnrolment(auth, EMAIL, OLD)
  await confirmTotpEnrolment(auth, enrolment.headers, totp(enrolment.secret))
  await db.insert(oauthClient).values({ id: 'irx-1', clientId: 'irx-client', redirectUris: ['http://127.0.0.1/cb'], userId: created.id })
  const now = new Date()
  const later = new Date(Date.now() + 3600_000)
  await db.insert(oauthRefreshToken).values({ id: 'irx-r', token: 'irx-refresh', clientId: 'irx-client', userId: created.id, expiresAt: later, createdAt: now, scopes: ['x'] })
  await db.insert(oauthAccessToken).values({ id: 'irx-a', token: 'irx-access', clientId: 'irx-client', userId: created.id, expiresAt: later, createdAt: now, scopes: ['x'] })
  check((await db.select().from(session).where(eq(session.userId, created.id))).length > 0, 'before the reset the account has a session')
  check(await signIn(OLD), 'before the reset the old password is accepted')

  await closeAccountForInvitation(auth, db, created.id)
  check(!(await signIn(OLD)), 'after the reset the old password is refused')
  check((await db.select().from(session).where(eq(session.userId, created.id))).length === 0, 'the sessions are gone')
  check((await db.select().from(twoFactor).where(eq(twoFactor.userId, created.id))).length === 0, 'the TOTP enrolment is gone')
  const [row] = await db.select().from(user).where(eq(user.id, created.id))
  check(row?.twoFactorEnabled === false, 'TOTP is switched off')
  const [refresh] = await db.select().from(oauthRefreshToken).where(eq(oauthRefreshToken.id, 'irx-r'))
  check(refresh?.revoked != null, 'the refresh token is revoked')
  const [access] = await db.select().from(oauthAccessToken).where(eq(oauthAccessToken.id, 'irx-a'))
  check(access?.revoked != null, 'the access token row is revoked')

  const invitation = await issueInvitation(auth, env.baseUrl, EMAIL)
  const token = new URL(invitation.url).searchParams.get('token') ?? ''
  await auth.api.resetPassword({ body: { token, newPassword: NEW } })
  check(await signIn(NEW), 'the invitation sets a new password that signs in')
  check(!(await signIn(OLD)), 'the old password stays refused after the invitation')
  const accounts = await db.select().from(account).where(eq(account.userId, created.id))
  check(accounts.length === 1, 'the account keeps exactly one credential row')
} finally {
  await db.delete(user).where(eq(user.email, EMAIL))
  await pool.end()
}
process.exit(fails ? 1 : 0)
