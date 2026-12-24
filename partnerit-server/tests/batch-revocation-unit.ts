// Unit check that a batch is stored only while its device and its user are still allowed (server/lib/sync.ts `storeBatch` with
// `recheck`, server/lib/resource-auth.ts `ensureAllowed`): the token is checked when the request arrives, the body may be
// read later, and a revocation, a ban or a reset in between must stop the batch. The check is made inside the transaction of the
// write, under a share lock on the rows of the device and the user, so a revocation that is under way waits for a batch
// that is being stored or is seen by it. Run as `npx tsx tests/batch-revocation-unit.ts` (DATABASE_URL, AUTH_SECRET and BASE_URL
// set); the rows it creates are removed at the end; one PASS/FAIL line per assertion.
import { and, eq, like } from 'drizzle-orm'
import { createAccountWithPassword } from '../server/lib/accounts'
import { createAuth } from '../server/lib/auth'
import { createDb } from '../server/lib/db'
import { loadEnv } from '../server/lib/env'
import { AuthFailure } from '../server/lib/resource-auth'
import { voidIssuedTokens } from '../server/lib/revocation'
import { storeBatch } from '../server/lib/sync'
import { device, incident, syncItem, syncStream, user } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const env = loadEnv(false)
const { db, pool } = createDb(env.databaseUrl)
const auth = createAuth(db, env)
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

const EMAIL = 'batch-revocation-unit@example.invalid'
const DEVICES = ['bru-device-1', 'bru-device-2', 'bru-device-3', 'bru-device-4', 'bru-device-5']
const batchOf = (number: number) => ({ stream: 'incidents' as const, items: [{ number, sha256: 'a'.repeat(64), payload: { kind: 'incident', incident_id: `bru-inc-${number}` } }] })
const outcomeOf = async (promise: Promise<unknown>) => {
  try {
    await promise
    return 'stored'
  } catch (error) {
    return error instanceof AuthFailure ? error.code : `error: ${String(error)}`
  }
}
const stored = async (deviceId: string) => (await db.select().from(syncItem).where(eq(syncItem.deviceId, deviceId))).length

try {
  const created = await createAccountWithPassword(auth, { email: EMAIL, name: 'Batch Revocation', password: 'batch-revocation-fake-1', roles: ['operator'] })
  for (const id of DEVICES) await db.insert(device).values({ clientId: id, name: id, userId: created.id })
  const iat = Math.floor(Date.now() / 1000)
  const who = (deviceId: string, issuedAt = iat) => ({ userId: created.id, deviceId, recheck: { issuedAt } })

  check((await outcomeOf(storeBatch(db, who(DEVICES[0]!), batchOf(1)))) === 'stored' && (await stored(DEVICES[0]!)) === 1, 'a batch of a device that is still allowed is stored')

  // ---- the state changed before the write ----
  await db.update(device).set({ revokedAt: new Date() }).where(eq(device.clientId, DEVICES[1]!))
  check((await outcomeOf(storeBatch(db, who(DEVICES[1]!), batchOf(1)))) === 'device_revoked' && (await stored(DEVICES[1]!)) === 0, 'a batch of a revoked device is refused and nothing is stored')
  await db.update(user).set({ banned: true }).where(eq(user.id, created.id))
  check((await outcomeOf(storeBatch(db, who(DEVICES[2]!), batchOf(1)))) === 'user_disabled' && (await stored(DEVICES[2]!)) === 0, 'a batch of a banned user is refused and nothing is stored')
  await db.update(user).set({ banned: false }).where(eq(user.id, created.id))
  await voidIssuedTokens(db, created.id)
  check((await outcomeOf(storeBatch(db, who(DEVICES[3]!, iat - 30), batchOf(1)))) === 'invalid_token' && (await stored(DEVICES[3]!)) === 0, 'a batch under a ticket issued before the sessions were ended is refused')
  await db.delete(device).where(eq(device.clientId, DEVICES[4]!))
  check((await outcomeOf(storeBatch(db, who(DEVICES[4]!, iat + 60), batchOf(1)))) === 'unknown_device', 'a batch of a device that is gone is refused')

  // ---- the revocation is under way while the batch is written ----
  const holder = await pool.connect()
  try {
    await db.update(device).set({ revokedAt: null }).where(eq(device.clientId, DEVICES[1]!))
    await holder.query('begin')
    await holder.query('update device set revoked_at = now() where client_id = $1', [DEVICES[1]])
    let settled = false
    const pending = outcomeOf(storeBatch(db, who(DEVICES[1]!, iat + 60), batchOf(2))).then((r) => { settled = true; return r })
    await sleep(400)
    check(!settled, 'a batch waits for a revocation that is being committed')
    await holder.query('commit')
    check((await pending) === 'device_revoked' && (await stored(DEVICES[1]!)) === 0, 'and is refused when the revocation commits')
  } finally {
    holder.release()
  }
} finally {
  await db.delete(incident).where(like(incident.deviceId, 'bru-device-%')) // the intake folded the stored incidents into the model
  await db.delete(syncItem).where(like(syncItem.deviceId, 'bru-device-%'))
  await db.delete(syncStream).where(like(syncStream.deviceId, 'bru-device-%'))
  await db.delete(device).where(and(like(device.clientId, 'bru-device-%')))
  await db.delete(user).where(eq(user.email, EMAIL))
  await pool.end()
}
process.exit(fails ? 1 : 0)
