// Account operations shared by the administrator script, the administration routes and the test seeder.
import { randomBytes } from 'node:crypto'
import { and, eq, isNull, like, sql } from 'drizzle-orm'
import { account, oauthAccessToken, session, twoFactor, user, verification } from '../db/schema'
import type { Db } from './db'
import { withdrawOpenCodes } from './delegation-records'
import { revokeRefreshTokens, voidIssuedTokens } from './revocation'
import { invitationSink, type Auth } from './auth'
import { INVITATION_SECONDS, ROLES, type Role } from './constants'

export function parseRoles(input: unknown): Role[] | null {
  if (!Array.isArray(input) || input.length === 0) return null
  const roles = [...new Set(input.map(String))]
  return roles.every((role): role is Role => (ROLES as readonly string[]).includes(role)) ? roles : null
}

/**
 * Creates a user with a random password that nobody sees (the user sets their own through the invitation link).
 * Used by administrators; the response never contains a password.
 */
export async function createUserForInvitation(auth: Auth, headers: Headers, input: { email: string; name: string; roles: Role[] }) {
  const placeholderPassword = randomBytes(32).toString('base64url')
  const created = await auth.api.createUser({
    headers,
    body: { email: input.email, name: input.name, password: placeholderPassword, role: input.roles as never },
  })
  return created.user
}

/**
 * Closes everything the account's old credentials opened, so that only the invitation can open it again: the stored
 * password is replaced by a random one that nobody sees (the invitation sets the new one), TOTP is switched off, and
 * browser sessions, refresh tokens, access-token rows, open delegation codes and every invitation link issued before are
 * ended, and the access tokens and window keys issued before this moment stop being accepted by this server (a core that
 * checks a ticket offline keeps it until it expires). Without the replaced password, switching TOTP off would leave the
 * account open to the old password alone.
 */
export async function closeAccountForInvitation(auth: Auth, db: Db, userId: string): Promise<void> {
  const ctx = await auth.$context
  const placeholder = await ctx.password.hash(randomBytes(32).toString('base64url'))
  await db.transaction(async (tx) => {
    await tx.update(account).set({ password: placeholder }).where(and(eq(account.userId, userId), eq(account.providerId, 'credential')))
    await tx.delete(session).where(eq(session.userId, userId))
    await tx.delete(twoFactor).where(eq(twoFactor.userId, userId))
    await tx.update(user).set({ twoFactorEnabled: false }).where(eq(user.id, userId))
    await tx.update(oauthAccessToken).set({ revoked: sql`now()` }).where(and(eq(oauthAccessToken.userId, userId), isNull(oauthAccessToken.revoked)))
    // The library stores a link's token as `reset-password:<token>` with the user's id as its value: every link issued before goes.
    await tx.delete(verification).where(and(like(verification.identifier, 'reset-password:%'), eq(verification.value, userId)))
  })
  await voidIssuedTokens(db, userId)
  await revokeRefreshTokens(db, { userId })
  await withdrawOpenCodes(db, { userId })
}

/** Issues a one-time link that lets the user choose a password and enrol TOTP. */
export async function issueInvitation(auth: Auth, baseUrl: string, email: string): Promise<{ url: string; expiresAt: string }> {
  const sink: { token?: string } = {}
  await invitationSink.run(sink, () => auth.api.requestPasswordReset({ body: { email } }))
  if (!sink.token) throw new Error('no invitation token was produced')
  const url = `${baseUrl}/setup?token=${encodeURIComponent(sink.token)}&email=${encodeURIComponent(email)}`
  return { url, expiresAt: new Date(Date.now() + INVITATION_SECONDS * 1000).toISOString() }
}

/**
 * Creates the first administrator directly in the database (no session exists yet) with a password the caller supplies.
 * Only the terminal script and the test seeder call this; there is no HTTP route for it.
 */
export async function createAccountWithPassword(auth: Auth, input: { email: string; name: string; password: string; roles: Role[] }) {
  const ctx = await auth.$context
  const user = await ctx.internalAdapter.createUser({ email: input.email, name: input.name, emailVerified: true, role: input.roles.join(',') }, undefined as never)
  await ctx.internalAdapter.linkAccount({ userId: user.id, providerId: 'credential', accountId: user.id, password: await ctx.password.hash(input.password) })
  return user
}

/** Starts TOTP enrolment for an account that has a password; returns the secret and the otpauth URI, and a session cookie to confirm with. */
export async function startTotpEnrolment(auth: Auth, email: string, password: string) {
  const signedIn = await auth.api.signInEmail({ body: { email, password }, returnHeaders: true })
  const cookie = signedIn.headers.getSetCookie().map((line) => line.split(';')[0]).join('; ')
  const headers = new Headers({ cookie })
  const enrolment = (await auth.api.enableTwoFactor({ headers, body: { password } })) as { totpURI: string }
  const secret = new URL(enrolment.totpURI).searchParams.get('secret') ?? ''
  return { totpUri: enrolment.totpURI, secret, headers }
}

export async function confirmTotpEnrolment(auth: Auth, headers: Headers, code: string) {
  await auth.api.verifyTOTP({ headers, body: { code } })
}
