// Unit check of the caps on unfinished device registrations (server/lib/devices.ts): one client address cannot fill the global
// cap and so lock out every other address. Every run happens in a transaction that is rolled back. Run as
// `npx tsx tests/pending-devices-unit.ts` (DATABASE_URL set); one PASS/FAIL line per assertion.
import { eq, isNull, like } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { addressKey, canRegisterAnotherDevice } from '../server/lib/devices'
import { MAX_PENDING_DEVICES, MAX_PENDING_DEVICES_PER_ADDRESS } from '../server/lib/constants'
import { device } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

const SECRET = 'fake-secret-for-the-unit-test'
const A = addressKey(SECRET, '203.0.113.7')
const B = addressKey(SECRET, '203.0.113.8')
check(A !== B && A.length === 32, 'two addresses have two different keys')
check(A === addressKey(SECRET, ' 203.0.113.7 '), 'the key of an address does not depend on white space')
check(addressKey(SECRET, '2001:db8:1:2:aaaa::1') === addressKey(SECRET, '2001:db8:1:3:bbbb::2'), 'two IPv6 addresses of one /48 share a key')
check(addressKey(SECRET, '2001:db8:1::1') !== addressKey(SECRET, '2001:db8:2::1'), 'IPv6 addresses of two /48 prefixes have two keys')
check(addressKey(SECRET, '2001:db8::1') === addressKey(SECRET, '2001:db8:0:1:ffff::2'), 'a /48 written with :: is the same prefix as written out')
check(addressKey(SECRET, '2001:db8::1') !== addressKey(SECRET, '2001:db8:1::1'), 'and differs from its neighbour')
check(addressKey(SECRET, '::ffff:203.0.113.7') !== addressKey(SECRET, '::ffff:203.0.113.8'), 'IPv4 addresses in IPv6 form keep one key each')
check(!A.includes('203'), 'the key does not contain the address')

class Rollback extends Error {}
try {
  await db.transaction(async (tx) => {
    // The counts below are of an empty table: what other cases of the whole run left unfinished stands aside until the rollback.
    await tx.delete(device).where(isNull(device.userId))
    const fill = async (from: string | null, n: number, tag: string) => {
      await tx.insert(device).values(Array.from({ length: n }, (_, i) => ({ clientId: `pdu_${tag}_${i}`, name: 'fake', registeredFrom: from })))
    }
    await fill(A, MAX_PENDING_DEVICES_PER_ADDRESS - 1, 'a')
    check(await canRegisterAnotherDevice(tx as never, A), 'an address below its cap may register')
    await fill(A, 1, 'a-last')
    check(!(await canRegisterAnotherDevice(tx as never, A)), 'an address at its cap is refused')
    check(await canRegisterAnotherDevice(tx as never, B), 'another address may still register while the first is at its cap')
    // The global cap stays the last bound.
    const rest = MAX_PENDING_DEVICES - MAX_PENDING_DEVICES_PER_ADDRESS
    for (let k = 0; k < Math.ceil(rest / MAX_PENDING_DEVICES_PER_ADDRESS); k++) await fill(`other-${k}`, Math.min(MAX_PENDING_DEVICES_PER_ADDRESS, rest - k * MAX_PENDING_DEVICES_PER_ADDRESS), `o${k}`)
    // At the global cap a client still registers: the oldest entry of the source that holds the most makes room.
    await tx.update(device).set({ createdAt: new Date(Date.now() - 60_000) }).where(eq(device.clientId, 'pdu_a_0'))
    await fill(null, 1, 'none')
    await tx.delete(device).where(eq(device.clientId, 'pdu_o0_0'))
    check(await canRegisterAnotherDevice(tx as never, B), 'at the global cap another address may still register')
    const left = await tx.select({ id: device.clientId }).from(device).where(like(device.clientId, 'pdu_%'))
    check(left.length === MAX_PENDING_DEVICES - 1 && left.some((r) => r.id === 'pdu_none_0'), 'one entry made room, not that of a small source', String(left.length))
    check(!left.some((r) => r.id === 'pdu_a_0'), 'the oldest entry of a largest source is the one that went')
    // A registration of the last minutes is spared while an older one can make room, also one of a smaller source.
    await fill(A, 1, 'a-again')
    await tx.update(device).set({ createdAt: new Date(Date.now() - 20 * 60_000) }).where(eq(device.clientId, 'pdu_none_0'))
    check(await canRegisterAnotherDevice(tx as never, B), 'at the global cap an old entry makes room')
    const now = await tx.select({ id: device.clientId }).from(device).where(like(device.clientId, 'pdu_%'))
    check(!now.some((r) => r.id === 'pdu_none_0') && now.some((r) => r.id === 'pdu_a_1'), 'the old entry went, the fresh ones of the largest source stay')
    throw new Rollback()
  })
} catch (error) {
  if (!(error instanceof Rollback)) throw error
}
await pool.end()
process.exit(fails ? 1 : 0)
