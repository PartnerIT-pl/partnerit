// Unit check of the request limits: the limited body reader, the token request's fields read as the library reads them, and the
// health check's pool (server/lib/body-limit.ts, request-guard.ts `tokenRequestFields`, health.ts). Run as `npx tsx tests/request-limits-unit.ts`
// (DATABASE_URL set); one PASS/FAIL line per assertion.
import { Readable } from 'node:stream'
import { BodyTooLarge, readLimitedBody } from '../server/lib/body-limit'
import { AUTH_MAX_BODY_BYTES } from '../server/lib/constants'
import { databaseHealth, resetHealth } from '../server/lib/health'
import { tokenRequestFields } from '../server/lib/request-guard'
import journal from '../drizzle/meta/_journal.json'
import pg from 'pg'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const source = (chunks: Buffer[], length?: number) => {
  const stream = Readable.from(chunks, { objectMode: false }) as Readable & { iterator(o?: unknown): AsyncIterableIterator<unknown> }
  return { headers: length === undefined ? {} : { 'content-length': String(length) }, iterator: (o?: { destroyOnReturn?: boolean }) => stream.iterator(o) }
}
const outcome = async (src: ReturnType<typeof source>, limit: number) => {
  try {
    return { ok: await readLimitedBody(src, limit) }
  } catch (error) {
    return { error }
  }
}

// ---- the limited reader ----
const small = await outcome(source([Buffer.from('{"a":'), Buffer.from('1}')], 7), 64)
check('ok' in small && small.ok.toString() === '{"a":1}', 'a body under the limit is read whole')
const declared = await outcome(source([Buffer.from('x')], AUTH_MAX_BODY_BYTES + 1), AUTH_MAX_BODY_BYTES)
check(declared.error instanceof BodyTooLarge, 'a declared length above the limit is refused')
let pulled = 0
const endless = Readable.from((async function* () { for (;;) { pulled++; yield Buffer.alloc(16 * 1024) } })(), { objectMode: false }) as Readable & { iterator(o?: unknown): AsyncIterableIterator<unknown> }
const chunked = await outcome({ headers: {}, iterator: (o) => endless.iterator(o) }, AUTH_MAX_BODY_BYTES)
check(chunked.error instanceof BodyTooLarge && pulled <= 8, 'a body with no declared length is cut off at the limit, without reading the rest', `pulled ${pulled} chunks`)
endless.destroy()
const lied = await outcome(source([Buffer.alloc(200)], 5), 100)
check(lied.error instanceof BodyTooLarge, 'a declared length that understates the body does not get round the limit')

// ---- the fields of a token request ----
const JSONT = 'application/json; charset=utf-8'
const FORM = 'application/x-www-form-urlencoded'
check(JSON.stringify(tokenRequestFields(FORM, 'grant_type=authorization_code&client_id=dev-1&code=x')) === JSON.stringify({ clientId: 'dev-1', grant: 'authorization_code' }), 'a form token request is read')
check(JSON.stringify(tokenRequestFields(JSONT, '{"grant_type":"refresh_token","client_id":"dev-2"}')) === JSON.stringify({ clientId: 'dev-2', grant: 'refresh_token' }), 'a JSON token request is read')
const braced = tokenRequestFields(FORM, '{x=1&grant_type=authorization_code&client_id=dev-3')
check(braced?.clientId === 'dev-3' && braced.grant === 'authorization_code', 'a form that starts with a brace is read as a form, as the library reads it')
check(tokenRequestFields(FORM, 'client_id=first&client_id=last')?.clientId === 'last', 'of a repeated field the last counts, as for the library')
check(tokenRequestFields(JSONT, '{"client_id":')?.clientId === undefined, 'a broken JSON gives no fields')
check(tokenRequestFields('multipart/form-data; boundary=x', '--x') === undefined && tokenRequestFields('text/plain', 'client_id=a') === undefined && tokenRequestFields(null, 'client_id=a') === undefined, 'any other Content-Type is not a token request')

// ---- the health check ----
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const probe = new pg.Pool({ connectionString: url, max: 1 })
const connections = async () => Number((await probe.query("select count(*)::int as n from pg_stat_activity where datname = current_database() and pid <> pg_backend_pid()")).rows[0].n)
try {
  const baseline = await connections()
  await resetHealth()
  const answers = await Promise.all(Array.from({ length: 60 }, () => databaseHealth(url, journal.entries)))
  const during = await connections()
  check(answers.every((a) => a.database === 'ok' && a.schema === 'current'), 'the health check reports a current schema', JSON.stringify(answers[0]))
  check(during - baseline <= 1, 'sixty simultaneous checks hold at most one connection', `${baseline} -> ${during}`)
  const again = await databaseHealth(url, journal.entries)
  check(again === answers[0], 'a second check within a few seconds is answered from memory')
  const stale = await databaseHealth(url, journal.entries, Date.now() + 10_000)
  check(stale.database === 'ok', 'after the memory expires the database is asked again')
  const older = await databaseHealth(url, [...journal.entries, { when: 9_999_999_999_999, tag: 'future' }], Date.now() + 20_000)
  check(older.database === 'ok' && older.schema === 'older', 'a database that lacks a migration of the build is reported as older', JSON.stringify(older))
} finally {
  await resetHealth()
  await probe.end()
}
process.exit(fails ? 1 : 0)
