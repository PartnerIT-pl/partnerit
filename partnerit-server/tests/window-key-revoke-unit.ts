// Unit check that revoking a window key (server/lib/window-keys.ts `revokeWindowKey`, used by the route that revokes a key)
// also withdraws the delegation codes of its user that are still open: a code is checked against the key only when it is issued,
// so one issued a moment before the revocation could otherwise still be exchanged for tokens. A code that was redeemed, and a
// code of another user, stay. Run as `npx tsx tests/window-key-revoke-unit.ts` (DATABASE_URL, AUTH_SECRET and BASE_URL set);
// the rows it creates are removed at the end; one PASS/FAIL line per assertion.
import { eq, inArray } from 'drizzle-orm'
import { createAccountWithPassword } from '../server/lib/accounts'
import { createAuth } from '../server/lib/auth'
import { createDb } from '../server/lib/db'
import { loadEnv } from '../server/lib/env'
import { registerWindowKey, revokeWindowKey, windowKeyState } from '../server/lib/window-keys'
import { deviceDelegation, session, user, verification, windowKey } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const env = loadEnv(false)
const { db, pool } = createDb(env.databaseUrl)
const auth = createAuth(db, env)

const EMAILS = ['window-key-revoke-a@example.invalid', 'window-key-revoke-b@example.invalid']
const KEY = 'A'.repeat(43)

/** An open code of a user: the library's code row, the grant's session and the delegation record. */
async function openCode(userId: string, tag: string, redeemed = false) {
  const now = new Date()
  await db.insert(session).values({ id: `wkr-s-${tag}`, token: `wkr-t-${tag}`, userId, expiresAt: new Date(Date.now() + 60_000), createdAt: now, updatedAt: now })
  await db.insert(verification).values({ id: `wkr-v-${tag}`, identifier: `wkr-code-${tag}`, value: '{}', expiresAt: new Date(Date.now() + 60_000), createdAt: now, updatedAt: now })
  await db.insert(deviceDelegation).values({ id: `wkr-d-${tag}`, fromClientId: 'wkr-from', toClientId: 'wkr-to', userId, codeHash: `wkr-code-${tag}`, sessionId: `wkr-s-${tag}`, ...(redeemed ? { redeemedAt: now } : {}) })
}
const codeLeft = async (tag: string) => (await db.select().from(verification).where(eq(verification.identifier, `wkr-code-${tag}`))).length === 1

try {
  const a = await createAccountWithPassword(auth, { email: EMAILS[0]!, name: 'Key Revoke A', password: 'key-revoke-fake-password-1', roles: ['operator'] })
  const b = await createAccountWithPassword(auth, { email: EMAILS[1]!, name: 'Key Revoke B', password: 'key-revoke-fake-password-2', roles: ['operator'] })
  await registerWindowKey(db, a.id, KEY, 'wkr-from')
  await openCode(a.id, 'open')
  await openCode(a.id, 'done', true)
  await openCode(b.id, 'other')
  const [row] = await db.select({ id: windowKey.id }).from(windowKey).where(eq(windowKey.userId, a.id))
  check((await windowKeyState(db, a.id, KEY)) === 'usable' && (await codeLeft('open')), 'before the revocation the key is usable and its user has an open code')

  check(await revokeWindowKey(db, row!.id, b.id), 'the key is revoked')
  check((await windowKeyState(db, a.id, KEY)) === 'revoked', 'it is revoked for good')
  check(!(await codeLeft('open')), 'the open code of the key\'s user is withdrawn: a redemption fails as an unknown code')
  check((await db.select().from(session).where(eq(session.id, 'wkr-s-open'))).length === 0, 'its grant session is gone as well')
  check(await codeLeft('done'), 'a code that was redeemed is not touched')
  check(await codeLeft('other') && (await db.select().from(session).where(eq(session.id, 'wkr-s-other'))).length === 1, 'a code of another user is not touched')
  check(!(await revokeWindowKey(db, 'no-such-key', b.id)), 'an unknown key is still refused and withdraws nothing')
  check(await codeLeft('other'), 'the code of the other user is still there')
} finally {
  await db.delete(deviceDelegation).where(inArray(deviceDelegation.id, ['wkr-d-open', 'wkr-d-done', 'wkr-d-other']))
  await db.delete(verification).where(inArray(verification.identifier, ['wkr-code-open', 'wkr-code-done', 'wkr-code-other']))
  for (const email of EMAILS) await db.delete(user).where(eq(user.email, email))
  await pool.end()
}
process.exit(fails ? 1 : 0)
