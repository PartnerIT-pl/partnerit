// Unit checks of the synchronisation intake that need no server or database: token verification (with a locally made
// key), the secret check and batch validation. Run by tests/e2e-sync.sh as `npx tsx tests/sync-unit.ts`; prints one
// PASS/FAIL line per assertion and exits 1 when any failed.
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { checkAuditHash } from '../server/lib/audit-hash'
import { describeFailure } from '../server/lib/models/rebuild'
import { KeyCache, RateLimiter, verifyAccessToken, AuthFailure } from '../server/lib/resource-auth'
import { findSecret } from '../server/lib/secret-check'
import { auditGenesis, indexOf, indexOfRejected, parseBatch, SyncRequestError } from '../server/lib/sync'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`)
  if (!ok) fails++
}
const b64 = (value: unknown) => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url')

const { publicKey, privateKey } = generateKeyPairSync('ed25519')
const other = generateKeyPairSync('ed25519')
const keys = new KeyCache(async () => [{ id: 'k1', publicKey: JSON.stringify(publicKey.export({ format: 'jwk' })) }])
const ISS = 'http://127.0.0.1:1'
const AUD = 'urn:partnerit:api'
const NOW = 1_800_000_000
const make = (claims: Record<string, unknown>, { kid = 'k1', alg = 'EdDSA', key = privateKey } = {}) => {
  const head = b64({ alg, kid })
  const body = b64({ iss: ISS, aud: AUD, exp: NOW + 100, sub: 'u1', device_id: 'd1', ...claims })
  return `${head}.${body}.${sign(null, Buffer.from(`${head}.${body}`), key).toString('base64url')}`
}
const verdict = async (token: string, now = NOW) => {
  try {
    await verifyAccessToken(token, keys, { issuer: ISS, now })
    return 'ok'
  } catch (error) {
    return error instanceof AuthFailure ? `${error.code}: ${error.message}` : String(error)
  }
}

check((await verdict(make({}))) === 'ok', 'a correctly signed token with the right issuer and audience is accepted')
check((await verdict(make({ aud: 'urn:other' }))).includes('audience'), 'a token for another audience is refused')
check((await verdict(make({ aud: ['urn:other', AUD] }))) === 'ok', 'an audience list that contains ours is accepted')
check((await verdict(make({ iss: 'http://elsewhere' }))).includes('issuer'), 'a token from another issuer is refused')
check((await verdict(make({ exp: NOW - 1 }))).includes('expired'), 'an expired token is refused')
check((await verdict(make({}), NOW + 101)).includes('expired'), 'a token is refused from the second it expires')
check((await verdict(make({ exp: undefined }))).includes('expired'), 'a token without exp is refused')
check((await verdict(make({}, { key: other.privateKey }))).includes('signature'), 'a token signed with another key is refused')
check((await verdict(make({}, { kid: 'nope' }))).includes('key is unknown'), 'a token with an unknown key id is refused')
check((await verdict(make({}, { alg: 'none' }))).includes('EdDSA'), 'a token whose header says alg=none is refused')
check((await verdict(make({}, { alg: 'HS256' }))).includes('EdDSA'), 'a token whose header says HS256 is refused')
check((await verdict('not-a-token')).includes('malformed') && (await verdict('a.b.c')).includes('malformed'), 'garbage is refused as malformed')
const good = make({})
const [h, p, s] = good.split('.')
const tamperedBody = b64({ iss: ISS, aud: AUD, exp: NOW + 100, sub: 'someone-else', device_id: 'd1' })
check((await verdict(`${h}.${tamperedBody}.${s}`)).includes('signature'), 'a token with a changed payload is refused (signature)')
void p

const limiter = new RateLimiter(3, 1000)
check([0, 1, 2].every((i) => limiter.take('d', 100 + i) === 0) && limiter.take('d', 200) > 0 && limiter.take('other', 200) === 0 && limiter.take('d', 1200) === 0,
  'the rate limiter allows 3 per window per device, refuses the 4th with a wait, and recovers after the window')

const fakeJwt = `eyJ${'a'.repeat(12)}.eyJ${'b'.repeat(12)}.${'c'.repeat(16)}`
const kbFact = (command: string) => ({
  seq: 3, at: '2026-12-08T10:00:00.000Z', system_id: '00000000-0000-0000-0000-000000000000', kind: 'fact_added',
  fact_id: '11111111-1111-4111-8111-111111111111', host_id: '22222222-2222-4222-8222-222222222222',
  fact: { id: '11111111-1111-4111-8111-111111111111', host_id: '22222222-2222-4222-8222-222222222222', key: 'os.release.name', value: 'Debian', collector: 'linux.identity', command, collected_at: '2026-12-08T10:00:00.000Z', confidence: 'read' },
})
const rules: Array<[string, unknown, string | null]> = [
  ['a private key block', { text: 'x\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA' }, 'private_key_block'],
  ['an RSA private key block in a nested array', { a: [{ b: '-----BEGIN RSA PRIVATE KEY-----' }] }, 'private_key_block'],
  ['a public key block', { text: '-----BEGIN PUBLIC KEY-----' }, null],
  ['an access_token field', { access_token: 'fake-token-value-123456' }, 'token_field'],
  ['a refresh_token field nested', { data: { refresh_token: 'fake-token-value-123456' } }, 'token_field'],
  ['a redacted token field', { access_token: '[REDACTED]' }, null],
  ['a short token field', { access_token: 'abc' }, null],
  ['a Bearer value in free text', { text: 'curl -H "Authorization: Bearer fakefakefakefakefakefake1234"' }, 'bearer_value'],
  ['a JWT-shaped value', { text: fakeJwt }, 'jwt_value'],
  ['the word Bearer in prose', { text: 'the Bearer of this note' }, null],
  // A knowledge-base fact carries the command that produced it; the check looks into that field like any other string.
  ['a Bearer value in the command of a fact_added change', kbFact('curl -H "Authorization: Bearer fakefakefakefakefakefake1234" https://example.test'), 'bearer_value'],
  ['a private key block in the command of a fact_superseded change', { ...kbFact('x'), kind: 'fact_superseded', fact: { ...kbFact('x').fact, command: 'echo -----BEGIN RSA PRIVATE KEY-----' } }, 'private_key_block'],
  ['a JWT in the command of a fact', kbFact(`echo ${fakeJwt}`), 'jwt_value'],
  ['an ordinary fact with its command', kbFact("echo '== os-release'; cat /etc/os-release; echo '== end'"), null],
  ['an ordinary audit record', { v: 1, seq: 4, kind: 'tool_call_started', data: { tool: 'tmux_ssh_run', arguments_summary: 'uptime' } }, null],
]
// A value nested deeper than the intake accepts is refused, not left unchecked, and the deepest one the intake accepts is still looked into.
const nest = (depth: number, leaf: unknown) => { let v: unknown = leaf; for (let i = 0; i < depth; i++) v = { a: v }; return v }
check(findSecret(nest(60, { text: fakeJwt })) === 'jwt_value', 'secret check: a JWT 61 levels down is found')
check(findSecret(nest(70, { text: 'harmless' })) === 'nested_too_deep', 'secret check: a value nested beyond 64 levels is refused')
check(findSecret(nest(65, 'Bearer fake-token-value-1234567890')) === 'bearer_value', 'secret check: a text just beyond 64 levels is looked at, because the intake accepts it')
for (const [name, payload, expected] of rules) check(findSecret(payload) === expected, `secret check: ${name} -> ${expected ?? 'nothing'}`, String(findSecret(payload)))

const hex = 'a'.repeat(64)
const body = (items: unknown[], extra: Record<string, unknown> = {}) => ({ v: 1, stream: 'incidents', items, ...extra })
const item = (number: number, payload: Record<string, unknown> = { incident_id: 'inc-1' }) => ({ number, sha256: hex, payload })
const refuses = (input: unknown, code: string, status = 400) => {
  try {
    parseBatch(input)
    return false
  } catch (error) {
    return error instanceof SyncRequestError && error.code === code && error.status === status
  }
}
check(refuses({ v: 2, stream: 'kb', items: [] }, 'unsupported_version'), 'a batch of another version is refused')
check(refuses(body([item(1)], { stream: 'secrets' }), 'unknown_stream'), 'a stream outside the allow list is refused')
check(refuses(body([]), 'invalid_request'), 'an empty batch is refused')
check(refuses(body([item(1), item(3)]), 'not_consecutive'), 'numbers that skip are refused inside a batch')
check(refuses(body([{ number: 0, sha256: hex, payload: {} }]), 'invalid_item'), 'number 0 is refused')
check(refuses(body([{ number: 1, sha256: 'ABC', payload: {} }]), 'invalid_item'), 'a malformed sha256 is refused')
check(refuses(body([item(1, { other: 1 })]), 'invalid_item'), 'an incidents item without incident_id is refused')
check(refuses({ v: 1, stream: 'kb', items: [item(1, { system_id: 's1' })] }, 'invalid_item'), 'a kb item without a fact or document id is refused')
check(refuses({ v: 1, stream: 'beads', items: [item(1, { seq: 1 })] }, 'invalid_item'), 'a beads item without database_id is refused')
check(refuses(body(Array.from({ length: 501 }, (_, i) => item(i + 1))), 'batch_too_large', 413), 'more than 500 items are refused with 413')
check(refuses(body([item(1, { incident_id: 'i', blob: 'x'.repeat(256 * 1024) })]), 'item_too_large', 413), 'an item larger than 256 KiB is refused with 413')
{
  // PostgreSQL's jsonb cannot hold U+0000: such an item is stored with the text \u0000 instead of failing the batch.
  const recovered = { v: 1, seq: 5, kind: 'log_recovered', data: { offset: 10, length: 9, sha256: hex, note: 'torn\u0000tail' }, 'ke\u0000y': ['a\u0000b', { c: '\u0000' }], hash: hex }
  const stored = parseBatch({ v: 1, stream: 'audit', items: [{ number: 1, sha256: hex, payload: recovered }] }).items[0]!.payload
  const hasNul = (value: unknown): boolean =>
    typeof value === 'string' ? value.includes('\u0000') : Array.isArray(value) ? value.some(hasNul) : value && typeof value === 'object' ? Object.entries(value).some(([k, v]) => k.includes('\u0000') || hasNul(v)) : false
  check(hasNul(recovered) && !hasNul(stored), 'no NUL character is left in the payload of an item')
  check((stored.data as { note: string }).note === 'torn\\u0000tail', 'a NUL in a log_recovered item is replaced by the text \\u0000', JSON.stringify(stored.data))
  check(stored.kind === 'log_recovered' && stored.hash === hex && stored.seq === 5, 'the other fields of a NUL item are kept')
  check(Object.keys(stored).includes('ke\\u0000y') && !Object.keys(stored).some((k) => k.includes('\u0000')), 'a NUL in a key is replaced too')
  const clean = { incident_id: 'inc-1', note: 'a literal \\u0000 text and a tab\t' }
  check(JSON.stringify(parseBatch(body([{ number: 1, sha256: hex, payload: clean }])).items[0]!.payload) === JSON.stringify(clean), 'a payload without a NUL is passed on unchanged')
  // The same for the half of a surrogate pair that stands alone (a JSON text may escape one): `jsonb` refuses it, and so would the batch.
  const halves = parseBatch({ v: 1, stream: 'kb', items: [{ number: 1, sha256: hex, payload: { system_id: 's1', fact_id: 'f1', text: 'x\ud83dy', 'k\ude00': ['\ud83d'], pair: '\u{1F600}' } }] }).items[0]!.payload
  check(JSON.stringify(halves).isWellFormed() && halves.text === 'x\ufffdy' && halves.pair === '\u{1F600}', 'a lone half of a surrogate pair is replaced and a whole pair stays', JSON.stringify(halves))
  check(Object.keys(halves).includes('k\ufffd') && (halves['k\ufffd'] as string[])[0] === '\ufffd', 'a lone half in a key and in a list is replaced too')
  let deep: unknown = 'x'
  for (let i = 0; i < 100; i++) deep = { a: deep }
  check(refuses(body([item(1, { incident_id: 'i', deep })]), 'invalid_item'), 'a payload nested deeper than 64 levels is refused')
}
check(!refuses({ v: 1, stream: 'kb', items: [item(1, { system_id: 's1', document_id: 'd1' })] }, 'x'), 'a kb item with system_id and document_id is accepted')
check(refuses({ v: 1, stream: 'registry', items: [item(1, { host_id: 'h1' })] }, 'invalid_item'), 'a registry item without a kind is refused')
check(refuses({ v: 1, stream: 'registry', items: [item(1, { kind: 'host_created' })] }, 'invalid_item'), 'a registry item without a host or system id is refused')
{
  const hostItem = indexOf('registry', { number: 1, sha256: hex, payload: { kind: 'host_assigned', host_id: 'h1', system_id: 's1' } })
  const systemItem = indexOf('registry', { number: 2, sha256: hex, payload: { kind: 'system_created', system_id: 's1' } })
  check(hostItem.subject === 'h1' && hostItem.object === 's1' && systemItem.subject === 's1' && systemItem.object === null,
    'a registry item is indexed by its host (and the system of a host change), else by its system')
}
{
  // A workspace item names its workspace in `workspace_id` and also in `system_id` (for a server that predates workspaces): the workspace is the subject.
  const created = indexOf('registry', { number: 1, sha256: hex, payload: { kind: 'workspace_created', workspace_id: 'w1', system_id: 'w1', name: 'Client X', parent_id: null } })
  const alone = indexOf('registry', { number: 2, sha256: hex, payload: { kind: 'workspace_renamed', workspace_id: 'w1', name: 'Client Y' } })
  const set = indexOf('registry', { number: 3, sha256: hex, payload: { kind: 'system_workspace_set', system_id: 's1', workspace_id: 'w1' } })
  const hostSet = indexOf('registry', { number: 4, sha256: hex, payload: { kind: 'host_workspace_set', host_id: 'h1', workspace_id: null } })
  check(created.subject === 'w1' && created.object === null && alone.subject === 'w1', 'a workspace_* item is indexed by its workspace id, whether or not it also carries system_id')
  check(set.subject === 's1' && hostSet.subject === 'h1', 'system_workspace_set and host_workspace_set are indexed by their system and host, as before')
  check(refuses({ v: 1, stream: 'registry', items: [item(1, { kind: 'workspace_renamed', name: 'x' })] }, 'invalid_item'), 'a workspace item without any identifier is refused')
}
check(auditGenesis('device-fake-1') === '8e34e6bcc32ee21dedb3b71f25a325d66c01bf083a7eebc7d89b1a34d8ddfa8c', 'the audit genesis value matches the worked example of crates/audit')

// The record's own hash is recomputed the way crates/audit computes it (crates/audit/src/lib.rs, "Worked example").
{
  const worked = JSON.parse('{"v":1,"seq":1,"prev":"8e34e6bcc32ee21dedb3b71f25a325d66c01bf083a7eebc7d89b1a34d8ddfa8c","ts":"2026-11-30T00:53:20.000Z","device":"device-fake-1","user":"user-fake","conversation":"conv-fake","system":"system-fake","host":"host-fake","session":"sess-fake","kind":"tool_call_started","data":{"arguments_summary":"uptime","call_id":"call-1","tool":"tmux_ssh_run"},"hash":"1530c8fb815fd4d0e6ac0c870fa77ab870ad69e18bfb5190f95df3fc267ee53d"}')
  check(checkAuditHash(worked) === 'ok', 'the worked example of crates/audit hashes to the value in its documentation')
  check(checkAuditHash({ ...worked, data: { ...worked.data, tool: 'other_tool' } }) === 'mismatch', 'a changed body under an unchanged hash does not match')
  check(checkAuditHash({ ...worked, ts: '2026-11-30T00:53:21.000Z' }) === 'mismatch', 'a changed header field does not match')
  check(checkAuditHash({ ...worked, data: { tool: 'tmux_ssh_run', call_id: 'call-1', arguments_summary: 'uptime' } }) === 'ok', 'the keys of data in another order still match (the window writes them sorted)')
  const { session: _session, ...withoutSession } = worked
  check(checkAuditHash(withoutSession) === 'mismatch', 'a record that lacks a field the window always writes does not match')
  check(checkAuditHash({ ...worked, extra: 1 }) === 'mismatch', 'a record with a field the window never writes does not match')
  check(checkAuditHash({ ...worked, withheld: { reason: 'oversized', bytes: 9 }, data: {} }) === 'unverifiable', 'a stub (withheld) cannot be verified, and is not accused')
  check(checkAuditHash({ ...worked, hash: undefined }) === 'unverifiable' && checkAuditHash({ ...worked, hash: 'XYZ' }) === 'unverifiable', 'a record without a well-formed hash is left to the malformed_record check')
  // Records of the real window: written by the audit writer, read back and enqueued by the feeder, as the queue holds
  // them (the fixture is made and kept current by crates/feed/tests/server_hash.rs). The queue's payload has its keys
  // sorted, unlike the file line, and the server still has to recompute the writer's hash.
  const fed = readFileSync(new URL('./fixtures/audit-feed.jsonl', import.meta.url), 'utf8').trim().split('\n')
  const verdicts = fed.map((line) => checkAuditHash(JSON.parse(line)))
  check(fed.length === 3 && verdicts.every((v) => v === 'ok'), 'records of the real audit writer, as the feeder queued them, hash to their own hash', verdicts.join(','))
  check(fed.every((line) => parseBatch({ v: 1, stream: 'audit', items: [{ number: 1, sha256: hex, payload: JSON.parse(line) }] }).items[0]!.hashCheck === 'ok'), 'parseBatch accepts the real records without a flag')
  check(checkAuditHash({ ...JSON.parse(fed[2]!), data: { ...JSON.parse(fed[2]!).data, big: 1 } }) === 'mismatch', 'a real record with one value of data changed does not match')
  // Strings with escapes, non-ASCII text and a NUL, sealed like the window does (compact JSON of the fields in order).
  const seal = (record: Record<string, unknown>) => {
    const fields = Object.fromEntries(['v', 'seq', 'prev', 'ts', 'device', 'user', 'conversation', 'system', 'host', 'session', 'kind', 'data'].map((k) => [k, record[k] ?? null]))
    return { ...fields, hash: createHash('sha256').update(JSON.stringify(fields).slice(0, -1), 'utf8').digest('hex') }
  }
  const odd = seal({ ...worked, data: { arguments_summary: 'echo "zażółć" \\ \t\n\u0001 \u007f 日本 😀', nul: 'a\u0000b', nested: { b: [1, { z: 1, a: 2 }], a: null } } })
  check(checkAuditHash(odd) === 'ok', 'escapes, control characters, non-ASCII text and nesting are rebuilt exactly')
  const parsed = parseBatch({ v: 1, stream: 'audit', items: [{ number: 1, sha256: hex, payload: JSON.parse(JSON.stringify(odd)) }, { number: 2, sha256: hex, payload: { ...odd, data: { tool: 'x' } } }] })
  check(parsed.items[0]!.hashCheck === 'ok' && parsed.items[1]!.hashCheck === 'mismatch', 'parseBatch checks the hash on the payload as received, before a NUL is rewritten')
  check(parseBatch({ v: 1, stream: 'incidents', items: [item(1)] }).items[0]!.hashCheck === undefined, 'only the audit stream is checked')
}

// What the log line of a failed folding may say: codes and names, never the message of the database.
{
  const quoting = Object.assign(new Error('duplicate key value violates unique constraint; Key (tool)=(hunter2-fake) already exists'), { code: '23505', table: 'audit_record', constraint: 'audit_record_pk', detail: 'Key (tool)=(hunter2-fake)' })
  const wrapped = Object.assign(new Error('Failed query: insert into "audit_record" ... params: hunter2-fake'), { cause: quoting })
  const line = describeFailure(wrapped)
  check(line === 'sqlstate 23505, table audit_record, constraint audit_record_pk', 'a database error is described by its code, table and constraint', line)
  check(!describeFailure(wrapped).includes('hunter2') && !describeFailure(new TypeError('value hunter2-fake')).includes('hunter2'), 'no value of the data is in the description')
  check(describeFailure(new TypeError('value hunter2-fake')) === 'TypeError' && describeFailure('plain text') === 'unknown error', 'another error is described by its class only')
  check(describeFailure(Object.assign(new Error('x'), { code: '22P02', table: 'bad name; drop' })) === 'sqlstate 22P02', 'a table name that is not an identifier is left out')
}

// A refused item keeps its number but nothing of the secret: an identifier that itself looks like a secret is dropped.
const leaky = { number: 1, sha256: hex, payload: { incident_id: fakeJwt, kind: 'opened' } }
check(indexOf('incidents', leaky).subject === fakeJwt, 'an accepted item is indexed by its identifier as sent')
const cleaned = indexOfRejected('incidents', leaky)
check(cleaned.subject === null && cleaned.kind === 'opened', 'a refused item loses an identifier that looks like a secret and keeps the others', JSON.stringify(cleaned).slice(0, 40))
const plain = indexOfRejected('incidents', { number: 2, sha256: hex, payload: { incident_id: 'inc-2', access_token: 'fake-token-value-123456' } })
check(plain.subject === 'inc-2', 'a refused item keeps an identifier that is not a secret')

process.exit(fails > 0 ? 1 : 0)
