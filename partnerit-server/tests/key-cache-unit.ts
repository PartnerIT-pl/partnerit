// Unit check of the cache of the authorization server's public signing keys (server/lib/resource-auth.ts `KeyCache`): a key
// that was removed from the table, or whose time and grace period are over, stops verifying after the refresh time without a
// restart; a known key is not read again before then, an unknown one is (at most every 5 s). No database: the table is a list.
// Run as `npx tsx tests/key-cache-unit.ts`; one PASS/FAIL line per assertion.
import { generateKeyPairSync } from 'node:crypto'
import { KeyCache } from '../server/lib/resource-auth'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`)
  if (!ok) fails++
}
const jwk = () => JSON.stringify(generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }))
const DAY = 24 * 3600 * 1000
let table: Array<{ id: string; publicKey: string; expiresAt?: Date | null }> = [{ id: 'k1', publicKey: jwk() }, { id: 'k2', publicKey: jwk() }]
let loads = 0
let now = 1_800_000_000_000
const cache = new KeyCache(async () => { loads++; return table }, () => now)

check(!!(await cache.get('k1')) && loads === 1, 'a key is read from the table')
now += 10_000
check(!!(await cache.get('k2')) && loads === 1, 'a known key is not read again within the refresh time')
check((await cache.get('nope')) === undefined && loads === 2, 'an unknown identifier reads the table again')
check((await cache.get('nope2')) === undefined && loads === 2, 'and not again within 5 seconds')
table = [table[1]!]
now += 30_000
check(!!(await cache.get('k1')), 'a key removed from the table verifies until the refresh time')
now += 61_000
check((await cache.get('k1')) === undefined && !!(await cache.get('k2')), 'after the refresh time the removed key is gone and the other one stays')
table = [{ id: 'k2', publicKey: jwk(), expiresAt: new Date(now - 31 * DAY) }, { id: 'k3', publicKey: jwk(), expiresAt: new Date(now - 29 * DAY) }, { id: 'k4', publicKey: 'not a key' }]
now += 61_000
check((await cache.get('k2')) === undefined && !!(await cache.get('k3')) && (await cache.get('k4')) === undefined, 'a key whose time and grace period are over is skipped, one still in its grace period and a row that is no key are handled', '')
process.exit(fails ? 1 : 0)
