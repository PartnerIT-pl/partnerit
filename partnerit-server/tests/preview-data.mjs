// Preview data of the server's pages (`npm run preview:pages`, scripts/preview-pages.sh). It fills a throwaway database
// through the real endpoints only: accounts of every role and state, devices, and uploads of all four streams in the
// shapes of tests/e2e-manager.mjs, with enough rows to see paging, every state and every flag kind. Nothing is written
// to the database directly. Every name, host and value is visibly fake; the secret-shaped strings are assembled at run
// time and appear only in uploads that the intake must refuse.
//
//   node tests/preview-data.mjs load            fill the database behind PREVIEW_BASE_URL, write PREVIEW_STATE_FILE
//   node tests/preview-data.mjs code <account>  print the address, the fake password and the current code of an account
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { ADMIN_EMAIL, ADMIN_PASSWORD, USER_PASSWORD, sealAudit } from './lib/fake.mjs'
import { Jar, makeClient, RES } from './lib/client.mjs'
import { totp } from './lib/totp.mjs'

const STATE_FILE = process.env.PREVIEW_STATE_FILE
const [mode = 'load', which] = process.argv.slice(2)

if (mode === 'code') {
  const state = JSON.parse(readFileSync(STATE_FILE, 'utf8'))
  const account = state.accounts[which]
  if (!account) {
    console.error(`unknown account; one of: ${Object.keys(state.accounts).join(', ')}`)
    process.exit(2)
  }
  console.log(`${account.email}  password: ${account.password}  code: ${account.secret ? totp(account.secret) : '(second factor not set up)'}`)
  process.exit(0)
}

const B = process.env.PREVIEW_BASE_URL
const ADMIN_SECRET = readFileSync(process.env.PREVIEW_ADMIN_TOTP_FILE, 'utf8').trim()
const sha = (value) => createHash('sha256').update(typeof value === 'string' ? value : JSON.stringify(value)).digest('hex')
const { http, signIn, registerDevice, login, freshIp } = makeClient(B)
const must = (res, what) => {
  if (res.status !== 200) throw new Error(`${what}: ${res.status} ${res.text.slice(0, 200)}`)
  return res
}

// A deterministic sequence, so that two runs give the same preview.
let seed = 20261208
const next = () => (seed = (seed * 1103515245 + 12345) % 2147483648)
const pick = (list) => list[next() % list.length]
const pad = (n, width = 2) => String(n).padStart(width, '0')

// Secret-shaped text, assembled here and never written in full in a file: the intake must refuse every upload that holds it.
const BEARER = `Bearer ${'Pv1x'.repeat(7)}`
const TOKEN_VALUE = `${'pv'.repeat(8)}-fake-value`

// ---- accounts ----
const admin = await signIn(ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_SECRET)

/** Creates a user as the administrator; with `setUp` the user also chooses the fake password and enrols the second factor. */
async function account(email, name, roles, { setUp = true } = {}) {
  const created = must(await http('POST', '/api/admin/users', { jar: admin, ip: '10.0.0.1', json: { email, name, roles } }), `create ${email}`)
  const out = { id: created.data.user.id, email, name, roles, password: USER_PASSWORD, secret: null, invitation: created.data.invitation.url }
  if (!setUp) return out
  const token = new URL(out.invitation).searchParams.get('token')
  const jar = new Jar()
  const ip = freshIp()
  must(await http('POST', '/api/auth/reset-password', { jar, ip, json: { token, newPassword: USER_PASSWORD } }), `password of ${email}`)
  must(await http('POST', '/api/auth/sign-in/email', { jar, ip, json: { email, password: USER_PASSWORD } }), `sign-in of ${email}`)
  const enable = must(await http('POST', '/api/auth/two-factor/enable', { jar, ip, json: { password: USER_PASSWORD } }), `enrolment of ${email}`)
  out.secret = new URL(enable.data.totpURI).searchParams.get('secret')
  must(await http('POST', '/api/auth/two-factor/verify-totp', { jar, ip, json: { code: totp(out.secret) } }), `first code of ${email}`)
  await http('POST', '/api/auth/sign-out', { jar, ip, json: {} })
  out.invitation = null
  return out
}

const accounts = {
  admin: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD, secret: ADMIN_SECRET, roles: ['admin'] },
  manager: await account('manager@example.invalid', 'Preview Manager', ['manager']),
  operatorA: await account('operator-a@example.invalid', 'Preview Operator A', ['operator']),
  operatorB: await account('operator-b@example.invalid', 'Preview Operator B', ['operator']),
  lead: await account('team-lead@example.invalid', 'Preview Team Lead', ['manager', 'operator']),
  banned: await account('banned@example.invalid', 'Preview Banned Operator', ['operator']),
  // An operator whose application has uploaded nothing yet: every list is empty for this account.
  newcomer: await account('new-operator@example.invalid', 'Preview New Operator', ['operator']),
  // Invited, never set up: the list shows "setup pending", and the invitation opens the first step of /setup.
  invited: await account('invited@example.invalid', 'Preview Invited Operator', ['operator'], { setUp: false }),
  // Signed in with a password only: every signed-in page sends this account to /setup.
  noSecondFactor: await account('no-second-factor@example.invalid', 'Preview Without Second Factor', ['manager'], { setUp: false }),
}
{
  const a = accounts.noSecondFactor
  const jar = new Jar()
  const ip = freshIp()
  must(await http('POST', '/api/auth/reset-password', { jar, ip, json: { token: new URL(a.invitation).searchParams.get('token'), newPassword: USER_PASSWORD } }), 'password of the account without a second factor')
  a.invitation = null
}

// ---- devices ----
// `labels` are the optional host and account a core reports at registration (the computer it runs on and the account
// it runs as); a core that reports none shows a dash on the device page.
// `windowKey` is the public key of the PartnerIT application the sign-in goes through: the server registers it for the user.
const register = async (name, labels = null) => (labels ? (await http('POST', '/api/auth/device/register', { json: { name, ...labels }, ip: freshIp() })).data?.device_id : await registerDevice(name))
const enrol = async (name, user, labels = null, windowKey = undefined) => {
  const deviceId = await register(name, labels)
  const tokens = await login({ deviceId, email: user.email, secret: user.secret, windowKey })
  return { deviceId, name, token: tokens.access_token, refreshToken: tokens.refresh_token, next: { audit: 1, beads: 1, incidents: 1, kb: 1, registry: 1 } }
}
// Operator A's applications, each with its own key (Ed25519, the public key as raw base64url, as the window makes it): the
// one on the laptop, revoked by the manager further down, and the one on the workstation, which signs a further core in.
const windowKeyPair = () => { const { publicKey, privateKey } = generateKeyPairSync('ed25519'); return { pub: publicKey.export({ format: 'jwk' }).x, priv: privateKey } }
const laptopKey = windowKeyPair()
const workstationKey = windowKeyPair()
const devA = await enrol('preview-laptop-a', accounts.operatorA, null, laptopKey.pub)
const devA2 = await enrol('preview-workstation-a', accounts.operatorA, { host: 'ws-a.office.example.test', account: 'operator-a' }, workstationKey.pub)
// A core on a jumphost, signed in as operator A: its audit records name the core in their context.
const devCore = await enrol('jump01 (operations)', accounts.operatorA, { host: 'jump01.dc1.example.test', account: 'ops-a' })
const devB = await enrol('preview-laptop-b', accounts.operatorB, { host: 'lt-b.office.example.test', account: 'operator-b' })
const devOld = await enrol('preview-retired-laptop-b', accounts.operatorB)
const devBanned = await enrol('preview-laptop-of-banned', accounts.banned)
// A user who is deleted further down: the two devices stay in the list, revoked, with only the stored user identifier.
// The account is not in `accounts`, because nobody can sign in with it afterwards.
const departed = await account('departed@example.invalid', 'Preview Departed Operator', ['operator'])
const devDeparted = await enrol('preview-laptop-of-departed', departed)
const devDeparted2 = await enrol('preview-desktop-of-departed', departed)

// ---- delegated sign-ins ----
// The workstation's application signs operator A in on a backup core without asking again: the workstation's core
// renews its ticket, asks for a one-time code with the application's signature (server/lib/window-keys.ts), and the
// backup core redeems it. A second code, for a lab core, is never redeemed.
const pkce = () => { const verifier = randomBytes(32).toString('base64url'); return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') } }
async function delegateFrom(caller, key, target) {
  const renewed = must(await http('POST', '/api/auth/oauth2/token', { form: { grant_type: 'refresh_token', refresh_token: caller.refreshToken, client_id: caller.deviceId, resource: RES } }), 'renewal before a delegation')
  caller.token = renewed.data.access_token
  caller.refreshToken = renewed.data.refresh_token
  const code = pkce()
  const signedAt = Math.floor(Date.now() / 1000)
  const signed = Buffer.from(`partnerit-delegation-v1\n${caller.deviceId}\n${target}\n${code.challenge}\n${signedAt}`)
  const issued = must(await http('POST', '/api/auth/device/delegate', {
    headers: { authorization: `Bearer ${caller.token}` },
    json: { client_id: target, code_challenge: code.challenge, window_key: key.pub, signature: sign(null, signed, key.priv).toString('base64url'), signed_at: signedAt },
  }), 'delegation')
  return { ...code, code: issued.data.code }
}
const devBackup = { deviceId: await register('jump02 (backup)', { host: 'jump02.dc1.example.test', account: 'backup-a' }), name: 'jump02 (backup)' }
const toBackup = await delegateFrom(devA2, workstationKey, devBackup.deviceId)
must(await http('POST', '/api/auth/oauth2/token', { form: { grant_type: 'authorization_code', code: toBackup.code, code_verifier: toBackup.verifier, client_id: devBackup.deviceId, resource: RES } }), 'redemption of the delegation')
const devLab = await register('lab03 (test)', { host: 'lab03.lab.example.test', account: 'ops-a' })
await delegateFrom(devA2, workstationKey, devLab)

/** Uploads payloads as consecutive items of a stream, in batches the intake accepts. */
async function send(dev, stream, payloads) {
  for (let at = 0; at < payloads.length; at += 200) {
    const part = payloads.slice(at, at + 200)
    const items = part.map((payload, i) => ({ number: dev.next[stream] + i, sha256: sha(payload), payload }))
    must(await http('POST', '/api/sync/batch', { headers: { authorization: `Bearer ${dev.token}` }, json: { v: 1, stream, items } }), `upload of ${stream} from ${dev.name}`)
    dev.next[stream] += part.length
  }
}

// ---- identifiers of the knowledge base ----
const S1 = '11111111-1111-4111-8111-111111111111'
const S2 = '22222222-2222-4222-8222-222222222222'
const S3 = '33333333-3333-4333-8333-333333333333'
const S7 = '77777777-7777-4777-8777-777777777777'
const NIL = '00000000-0000-0000-0000-000000000000'
const H = (n) => `aaaaaaaa-0000-4000-8000-0000000000${pad(n)}`
// The records of the clusters section further down.
const recorded = JSON.parse(readFileSync(new URL('./fixtures/cluster-items.json', import.meta.url), 'utf8'))
const { cluster: CLUSTER, account: ACCOUNT, unconfirmed_cluster: DEV, machine: WEB, shop: SHOP, billing: BILLING } = recorded.roles
const F = (n) => `ffffffff-0000-4000-8000-000000000${pad(n, 3)}`
// The workspaces (made further down): a client and, inside it, its production.
const WS_CLIENT = 'ee000000-0000-4000-8000-000000000001'
const WS_PRODUCTION = 'ee000000-0000-4000-8000-000000000002'
const SYSTEMS = [S1, S1, S1, S2, S2, S3]
const hostOf = { [S1]: [H(1), H(2)], [S2]: [H(3)], [S3]: [H(4), H(5)] }

// ---- incidents (crates/feed/src/incidents.rs, crates/mcp/src/secret_hooks.rs) ----
const RULES = [
  ['text.secret.password', 'password'], ['text.secret.password', 'password'], ['text.secret.token', 'token'], ['posix.secret.token', 'token'],
  ['text.secret.private-key.pem', 'private-key'], ['text.secret.github.token', 'github-token'],
]
const ROUTES = [
  ['tool_result', { kind: 'tool_call', tool: 'tmux_ssh_run' }], ['tool_result', { kind: 'tool_call', tool: 'rdp_run' }], ['command', { kind: 'tool_call', tool: 'tmux_ssh_run' }],
  ['claude_code_tool', { kind: 'agent_hook', tool: 'Bash' }], ['copilot_tool', { kind: 'agent_hook', tool: 'shell' }],
  ['codex_tool', { kind: 'agent_hook', tool: 'Bash' }], ['opencode_tool', { kind: 'agent_hook', tool: 'read' }], ['pi_tool', { kind: 'agent_hook', tool: 'bash' }], ['grok_tool', { kind: 'agent_hook', tool: 'run_terminal_command' }], ['antigravity_tool', { kind: 'agent_hook', tool: 'run_command' }], ['user_prompt', { kind: 'prompt', tool: null }],
]
const REACH = ['yes', 'no', 'no', 'unknown']
function incident(id, o) {
  return {
    v: 1, kind: 'incident', incident_id: id, id, who: { user: o.user, conversation: o.conversation }, where: { system: o.system, host: o.host, session: o.session },
    detected_at: o.at, route: o.route, rule: o.rule, secret_type: o.type, marker: `[REDACTED:${o.type}:1]`,
    location: { origin: { ...o.origin, call_id: `call-${id}` }, field: 'output', line: 1, offset: 4 },
    reached: { model: o.model, host: o.reachedHost, disk: o.disk }, state: { state: 'open' }, correlation: 'fake-correlation-key', occurrences: o.occurrences, ...(o.format ? { format: o.format } : {}), ...(o.context ?? {}),
  }
}
const decision = (id, state, by, at) => ({ v: 1, kind: 'incident_state', incident_id: id, state: { state, by, at } })

/** `count` incidents of one device over the four weeks before 2026-12-08, most of them decided. */
function incidentsOf(prefix, user, count, { undecided = 3 } = {}) {
  const out = []
  for (let i = 1; i <= count; i++) {
    // As the application makes them (crates/secrets/src/sink.rs): `inc-<64 random bits>-<counter>`.
    const id = `inc-${sha(prefix).slice(0, 16)}-${i}`
    const day = 10 + Math.floor(((i - 1) * 28) / count)
    const at = new Date(Date.UTC(2026, 10, day, 7 + (next() % 10), next() % 60, next() % 60))
    const [rule, type] = pick(RULES)
    const [route, origin] = pick(ROUTES)
    const system = pick(SYSTEMS)
    out.push(incident(id, {
      user, conversation: `conv-${prefix}-${pad(1 + (i % 7))}`, system, host: pick(hostOf[system]), session: `sess-${prefix}-${pad(1 + (i % 5))}`, at: at.toISOString(),
      route, origin, rule, type, model: pick(REACH), reachedHost: route === 'command' ? 'no' : pick(REACH), disk: pick(['unknown', 'unknown', 'no', 'yes']), occurrences: 1 + (next() % 9 === 0 ? next() % 6 : 0),
    }))
    if (i <= count - undecided) out.push(decision(id, next() % 3 === 0 ? 'dismissed' : 'confirmed', user, new Date(at.getTime() + (5 + (next() % 240)) * 60000).toISOString()))
  }
  return out
}
// An output too large to check: not a detection. The rule names the reason and the secret type is `unchecked`.
const unchecked = (id, user, at, model, rule = 'hook.unchecked.too-large') => incident(id, {
  user, conversation: 'conv-a-03', system: S1, host: H(1), session: 'sess-a-02', at, route: 'claude_code_tool', origin: { kind: 'agent_hook', tool: 'Bash' },
  rule, type: 'unchecked', model, reachedHost: 'no', disk: 'unknown', occurrences: 1,
})
const incidentsA = [
  ...incidentsOf('inc-a', 'operator-a', 34),
  unchecked('inc-a-unchecked-1', 'operator-a', '2026-12-05T10:12:00.000Z', 'no'),
  unchecked('inc-a-unchecked-2', 'operator-a', '2026-12-07T15:40:00.000Z', 'unknown'),
  decision('inc-a-unchecked-1', 'confirmed', 'operator-a', '2026-12-05T10:30:00.000Z'),
  // One for each thing the format of a secret can say, and one that was checked and says nothing; the others are of a
  // version without the check.
  ...[['valid', 'text.secret.token', 'token'], ['invalid', 'text.secret.token', 'token'], ['expired', 'text.secret.jwt.token', 'jwt'], ['unknown', 'text.secret.password', 'password']].map(([format, rule, type], i) =>
    incident(`inc-a-format-${format}`, {
      user: 'operator-a', conversation: 'conv-a-04', system: S1, host: H(1), session: 'sess-a-03', at: `2026-12-07T16:0${i}:00.000Z`, route: 'tool_result', origin: { kind: 'tool_call', tool: 'tmux_ssh_run' },
      rule, type, model: 'no', reachedHost: 'yes', disk: 'no', occurrences: 1, format,
    })),
  // A kind of secret and a route that this server does not know (a newer application): shown as they are.
  incident('inc-a-newer', {
    user: 'operator-a', conversation: 'conv-a-04', system: S1, host: H(1), session: 'sess-a-03', at: '2026-12-07T16:05:00.000Z', route: 'newer_tool', origin: { kind: 'agent_hook', tool: 'read' },
    rule: 'text.secret.newer.key', type: 'newer-key', model: 'no', reachedHost: 'yes', disk: 'no', occurrences: 1,
  }),
  // The context of an incident since 2026-12-17 (crates/secrets/src/evidence.rs): the lines around the detection with the secret replaced by its
  // marker (the marker is counted in UTF-16 code units), what the agent did, and why there is no excerpt when there is none.
  incident('inc-a-ctx-file', {
    user: 'operator-a', conversation: 'conv-a-05', system: S1, host: H(1), session: 'sess-a-03', at: '2026-12-07T16:10:00.000Z', route: 'claude_code_tool', origin: { kind: 'agent_hook', tool: 'Read' },
    rule: 'text.secret.github.token', type: 'github-token', model: 'yes', reachedHost: 'no', disk: 'unknown', occurrences: 1,
    context: {
      agent_tool: 'Read', subject: { kind: 'file', text: '/w/notes.txt' },
      excerpt: { text: '# notes\nFIRST=ghp_[REDACTED:github-token:1]\nend\n', marker: { start: 18, end: 43 }, first_line: 1, cut_start: false, cut_end: false },
    },
  }),
  incident('inc-a-ctx-command', {
    user: 'operator-a', conversation: 'conv-a-05', system: S1, host: H(1), session: 'sess-a-03', at: '2026-12-07T16:12:00.000Z', route: 'claude_code_tool', origin: { kind: 'agent_hook', tool: 'Bash' },
    rule: 'text.secret.password', type: 'password', model: 'yes', reachedHost: 'no', disk: 'unknown', occurrences: 1,
    context: {
      agent_tool: 'Bash', subject: { kind: 'command', text: 'cat /w/app.env' },
      excerpt: { text: 'DB_HOST=db.example.test\nDB_PASSWORD=[REDACTED:password:1]\nDB_PORT=5432', marker: { start: 36, end: 57 }, first_line: 41, cut_start: true, cut_end: true },
    },
  }),
  // A message to an agent, blocked for its value; the person then allowed it, so the value reached the model.
  incident('inc-a-ctx-consent', {
    user: 'operator-a', conversation: 'conv-a-05', system: S1, host: H(1), session: 'sess-a-03', at: '2026-12-07T16:14:00.000Z', route: 'user_prompt', origin: { kind: 'agent_hook', tool: null },
    rule: 'text.secret.password', type: 'password', model: 'yes', reachedHost: 'no', disk: 'unknown', occurrences: 1,
    context: { excerpt: { text: 'Use DB_PASSWORD=[REDACTED:password:1] for the import', marker: { start: 16, end: 37 }, first_line: 1, cut_start: false, cut_end: false }, sent_with_consent: { by: 'operator-a', at: '2026-12-07T16:15:20.000Z' } },
  }),
  // What became of a command with a secret (`command`, since 2026-12-17).
  ...['ran', 'held', 'refused'].map((command, i) => incident(`inc-a-command-${command}`, {
    user: 'operator-a', conversation: 'conv-a-05', system: S1, host: H(1), session: 'sess-a-03', at: `2026-12-07T16:2${i}:00.000Z`, route: 'command', origin: { kind: 'tool_call', tool: 'tmux_ssh_run' },
    rule: 'posix.secret.registry-login', type: 'password', model: 'yes', reachedHost: command === 'ran' ? 'yes' : command === 'held' ? 'unknown' : 'no', disk: 'unknown', occurrences: 1,
    context: {
      command, subject: { kind: 'command', text: 'docker login -u deploy -p [REDACTED:password:1] registry.example.test' },
      excerpt: { text: 'docker login -u deploy -p [REDACTED:password:1] registry.example.test', marker: { start: 26, end: 47 }, first_line: 1, cut_start: false, cut_end: false },
    },
  })),
  incident('inc-a-ctx-nothing', {
    user: 'operator-a', conversation: 'conv-a-05', system: S1, host: H(1), session: 'sess-a-03', at: '2026-12-07T16:14:00.000Z', route: 'claude_code_tool', origin: { kind: 'agent_hook', tool: 'Bash' },
    rule: 'text.secret.token', type: 'token', model: 'unknown', reachedHost: 'no', disk: 'unknown', occurrences: 1,
    context: { agent_tool: 'Bash', subject: { kind: 'command', text: 'env' }, excerpt_missing: 'too_many' },
  }),
  // The incident for all secrets of an output behind the first 100 (crates/secrets/src/sink.rs, HitGroups): no excerpt, no subject. The
  // name of its tool carries a direction mark, as a tool of somebody else's MCP server could.
  incident('inc-a-ctx-rest', {
    user: 'operator-a', conversation: 'conv-a-05', system: S1, host: H(1), session: 'sess-a-03', at: '2026-12-07T16:15:00.000Z', route: 'tool_result', origin: { kind: 'tool_call', tool: 'read\u202Eelif_' },
    rule: 'text.secret.token', type: 'token', model: 'no', reachedHost: 'no', disk: 'unknown', occurrences: 1284, context: { excerpt_missing: 'too_many' },
  }),
  // A command in the background that had not ended (crates/mcp/src/secret_hooks.rs, `early`): a secret by its rule, and no output was seen.
  incident('inc-a-ctx-background', {
    user: 'operator-a', conversation: 'conv-a-05', system: S1, host: H(1), session: 'sess-a-03', at: '2026-12-07T16:16:00.000Z', route: 'antigravity_tool', origin: { kind: 'agent_hook', tool: 'run_command' },
    rule: 'text.secret.output.token', type: 'token', model: 'unknown', reachedHost: 'no', disk: 'unknown', occurrences: 1,
    context: { agent_tool: 'run_command', subject: { kind: 'command', text: 'kubectl create token deployer' }, excerpt_missing: 'not_checked' },
  }),
  // The output of a command in a cluster: the host of the incident is a record that is no machine.
  incident('inc-a-cluster', {
    user: 'operator-a', conversation: 'conv-a-06', system: SHOP, host: CLUSTER, session: null, at: '2026-12-07T15:52:00.000Z', route: 'tool_result', origin: { kind: 'tool_call', tool: 'kubectl_run' },
    rule: 'text.secret.token', type: 'token', model: 'no', reachedHost: 'no', disk: 'unknown', occurrences: 1,
  }),
  unchecked('inc-a-unreadable', 'operator-a', '2026-12-07T15:41:00.000Z', 'yes', 'hook.unchecked.unreadable'),
  { v: 1, kind: 'incident', incident_id: 'inc-a-refused', id: 'inc-a-refused', access_token: TOKEN_VALUE },
]
const incidentsA2 = incidentsOf('inc-w', 'operator-a', 12, { undecided: 1 })
const incidentsB = incidentsOf('inc-b', 'operator-b', 21, { undecided: 4 })
// The newest incidents and records of station B name the build farm of station A, which operator B may not read.
const BUILD_FARM = '66666666-6666-4666-8666-666666666666'
for (const item of incidentsB.filter((item) => item.kind === 'incident').slice(-2)) item.where.system = BUILD_FARM

// ---- audit (crates/audit): a hash chain per device ----
const genesis = (device) => sha(`partnerit-audit-genesis-v1:${device}`)
function auditChain(dev, specs, { breakAt = null } = {}) {
  let prev = genesis(dev.deviceId)
  return specs.map((spec, i) => {
    const seq = i + 1
    const record = sealAudit({
      v: 1, seq, prev: seq === breakAt ? sha('some other record') : prev, ts: spec.ts, device: dev.deviceId, user: spec.user, conversation: spec.conversation ?? null,
      system: spec.system ?? null, host: spec.host ?? null, session: spec.session ?? null, kind: spec.kind, data: spec.data ?? {},
    })
    prev = record.hash
    return record
  })
}
const COMMANDS = ['df -h', 'systemctl status nginx', 'journalctl -u backup --since today', 'uptime', 'ls -la /var/backups', 'Get-Service Spooler', 'ip -br addr', 'tail -n 50 /var/log/syslog']
/** A working day of one device: a login, tool calls with their results, approvals, a logout. */
function workingDays(user, prefix, days, callsPerDay) {
  const specs = []
  for (let d = 0; d < days; d++) {
    const at = (minute) => new Date(Date.UTC(2026, 10, 24 + d, 8, minute, (d * 7) % 60)).toISOString()
    let minute = 0
    specs.push({ ts: at(minute++), user, kind: 'login' })
    for (let c = 1; c <= callsPerDay; c++) {
      const system = pick(SYSTEMS)
      const where = { user, conversation: `conv-${prefix}-${pad(1 + (c % 4))}`, system, host: pick(hostOf[system]), session: `sess-${prefix}-${pad(1 + (c % 3))}` }
      const tool = pick(['tmux_ssh_run', 'tmux_ssh_run', 'tmux_ssh_run', 'rdp_run', 'vnc_screenshot', 'tmux_ssh_connect'])
      const callId = `call-${prefix}-${d}-${c}`
      if (c % 5 === 0) {
        const approval = `ap-${prefix}-${d}-${c}`
        specs.push({ ts: at(minute++), ...where, kind: 'approval_requested', data: { approval_id: approval, command: 'systemctl restart nginx', impact_summary: 'restarts one service on one host' } })
        specs.push({ ts: at(minute++), ...where, kind: pick(['approval_approved', 'approval_approved', 'approval_cancelled', 'approval_timed_out']), data: { approval_id: approval, impact_summary: 'restarts one service on one host' } })
      }
      specs.push({ ts: at(minute++), ...where, kind: 'tool_call_started', data: { tool, call_id: callId, arguments_summary: pick(COMMANDS) } })
      specs.push({ ts: at(minute++), ...where, kind: 'tool_call_finished', data: { tool, call_id: callId, outcome: { status: pick(['ok', 'ok', 'ok', 'ok', 'error', 'refused']) }, duration_ms: 40 + (next() % 4000), output_bytes: next() % 20000 } })
    }
    specs.push({ ts: at(minute++), user, kind: 'logout' })
  }
  return specs
}
// Device A: one record whose `prev` is wrong (number 4) and one record the intake refuses (the last one).
const auditA = auditChain(devA, [
  ...workingDays('operator-a', 'a', 1, 6),
  // Two hosts left the billing system, each with an issue: the copy of the first is on the server, the one of the second did not arrive.
  { ts: '2026-11-25T08:20:00.000Z', user: 'operator-a', system: S1, kind: 'hosts_moved', data: { from: S1, to: S2, issues: [['bil-4', 'ml-20']] } },
  { ts: '2026-11-25T08:21:00.000Z', user: 'operator-a', system: S1, kind: 'hosts_moved', data: { from: S1, to: S7, issues: [['bil-8', 'bld-3']] } },
  { ts: '2026-11-25T08:31:00.000Z', user: 'operator-a\u200B', conversation: 'conv-a-02', system: S1, host: H(1), session: 'sess-a-\u202E10', kind: 'tool_call_started', data: { tool: 'read\u202Eelif_', call_id: 'call-a-y', arguments_summary: 'rm -rf /srv/old \u202E# tset yrd\u200B', 'שם': 'ערך' } },
  { ts: '2026-11-25T08:32:00.000Z', user: 'operator-a', conversation: 'conv-a-02', system: S1, host: H(1), session: 'sess-a-01', kind: 'tool_call_started', data: { tool: 'tmux_ssh_run', call_id: 'call-a-x', arguments_summary: `curl -H "Authorization: ${BEARER}" https://svc.example.test` } },
], { breakAt: 4 })
// A record the application withheld itself (crates/feed/src/audit.rs): a stub with the reason and no data.
// Its last records are of an agent started in a workspace: the call names no system and is found through the conversation.
const auditA2 = auditChain(devA2, [
  ...workingDays('operator-a', 'w', 6, 10),
  { ts: '2026-12-16T11:00:00.000Z', user: 'operator-a', conversation: 'conv-w-workspace', kind: 'agent_launch_workspace', data: { workspace: WS_PRODUCTION, name: 'Production' } },
  { ts: '2026-12-16T11:02:00.000Z', user: 'operator-a', conversation: 'conv-w-workspace', kind: 'tool_call_finished', data: { tool: 'kb_search', call_id: 'call-w-workspace', outcome: { status: 'ok' }, duration_ms: 35, output_bytes: 512 } },
]).map((record, i) => (i === 20 ? { ...record, data: {}, withheld: { reason: 'oversized', bytes: 912344 } } : record))
const auditB = auditChain(devB, workingDays('operator-b', 'b', 2, 5).map((spec, i, all) => (i < all.length - 2 ? spec : { ...spec, system: BUILD_FARM })))
const auditOld = auditChain(devOld, workingDays('operator-b', 'r', 1, 2))
// The core's records carry `data.context.core` (server/lib/device-labels.ts, coreOf): which core instance wrote them, where.
const CORE = { instance: 'core-7f3a9c2e', host: 'jump01.dc1.example.test', account: 'ops-a' }
const auditCore = auditChain(devCore, workingDays('operator-a', 'c', 1, 4).map((spec) => ({ ...spec, data: { ...(spec.data ?? {}), context: { core: CORE } } })))

// ---- beads (crates/feed/src/beads.rs) ----
const header = (database, prefix, kind, seq, extra = {}) => ({ v: 1, kind, database_id: database, scope: database.startsWith('system:') ? 'system' : database === 'general' ? 'general' : 'area', scope_id: database === 'general' ? null : database.split(':')[1], prefix, project_id: `proj-${database}`, seq, ...extra })
const issueLine = (id, o) => ({ id, title: o.title, status: o.status ?? 'open', priority: o.priority ?? 2, issue_type: o.type ?? 'task', assignee: o.assignee ?? null, labels: o.labels ?? [], created_by: o.by ?? 'operator-a', created_at: o.created ?? '2026-11-20T10:00:00Z', updated_at: o.updated ?? o.created ?? '2026-11-20T10:00:00Z', closed_at: o.closed ?? null })
/** The journal of one Beads database: every issue is created, some are updated and closed, one is deleted. */
function journal(database, prefix, actor, titles) {
  const out = []
  let seq = 0
  const event = (op, id, issue, minute) => out.push({ ...header(database, prefix, 'event', ++seq), ts: `2026-11-${pad(20 + (seq % 9))}T10:${pad(minute % 60)}:00Z`, op, issue_id: id, actor, record: { seq, op, issue_id: id, issue } })
  titles.forEach(([title, o = {}], i) => {
    const id = `${prefix}-${i + 1}`
    const base = { title, priority: o.priority ?? 1 + (i % 4), type: o.type ?? pick(['task', 'task', 'bug', 'chore']), labels: o.labels ?? [], by: actor, created: `2026-11-${pad(20 + (i % 9))}T09:${pad(i)}:00Z` }
    event('create', id, issueLine(id, base), i)
    if (o.progress) event('update', id, issueLine(id, { ...base, status: 'in_progress', assignee: o.assignee ?? actor, updated: `2026-12-0${1 + (i % 7)}T11:${pad(i)}:00Z` }), i + 20)
    if (o.closed) event('close', id, issueLine(id, { ...base, status: 'closed', assignee: o.assignee ?? actor, updated: `2026-12-0${1 + (i % 7)}T14:${pad(i)}:00Z`, closed: `2026-12-0${1 + (i % 7)}T14:${pad(i)}:00Z` }), i + 40)
    if (o.deleted) event('delete', id, undefined, i + 50)
  })
  return out
}
const DB1 = `system:${S1}`
const beadsA = [
  // The first upload of a database is a full export. One of its issues was withheld by the application (too large):
  // the server knows that it exists and nothing else about it.
  { ...header(DB1, 'bil', 'snapshot', 0, { export_id: 'exp-1', part: 1, issues: [{ id: 'bil-9', withheld: { reason: 'oversized', bytes: 999999 } }] }) },
  { ...header(DB1, 'bil', 'snapshot_end', 0, { export_id: 'exp-1', parts: 1, issue_count: 1, resume: { seq: 0, ts: '2026-11-20T08:00:00Z', issue_id: 'bil-9', project_id: `proj-${DB1}` } }) },
  ...journal(DB1, 'bil', 'operator-a', [
    ['Fix the nightly backup job', { priority: 0, type: 'bug', labels: ['backup', 'ops'], progress: true, assignee: 'operator-a' }],
    ['Rotate the web server certificates', { priority: 1, labels: ['certificates'], closed: true }],
    ['Renew the VPN licence', { priority: 3, labels: ['vpn'], progress: true, assignee: 'operator-b' }],
    ['Prune old snapshots', { priority: 4, type: 'chore', deleted: true }],
    ['Move the log archive to the second volume', { priority: 2, labels: ['storage'] }],
    ['Document the restore procedure', { priority: 2, type: 'task', labels: ['backup', 'docs'], closed: true }],
    ['Check why the monitoring agent restarts every night on the application host and collect its logs before the next window', { priority: 1, type: 'bug', labels: ['monitoring'] }],
    ['Update the firewall rules after the network change', { priority: 1, progress: true, deleted: true }],
  ]),
  ...journal(`system:${S2}`, 'ml', 'operator-a', [['Prune old snapshots', { priority: 4, type: 'chore' }]]).map((e) => JSON.parse(JSON.stringify(e).replaceAll('ml-1', 'ml-20'))),
  ...journal('general', 'gn', 'operator-a', [['Plan the maintenance window', { priority: 2, progress: true }], ['Order replacement disks', { priority: 3, closed: true }], ['Review the on-call schedule', { priority: 3 }]]),
  ...journal('area:ops', 'ar', 'operator-a', [['Tidy the runbooks', { priority: 3 }], ['Agree the naming of test hosts', { priority: 4, type: 'chore', closed: true }]]),
]
const beadsRefused = [{ ...header(DB1, 'bil', 'event', 90), ts: '2026-12-08T10:05:00Z', op: 'update', issue_id: 'bil-3', actor: 'operator-a', record: { seq: 90, op: 'update', issue_id: 'bil-3', issue: issueLine('bil-3', { title: `Leaked ${BEARER}` }) } }]
const beadsB = journal(`system:${S2}`, 'ml', 'operator-b', [
  ['Upgrade the mail relay', { priority: 1, progress: true }], ['Add the second MX record', { priority: 2, closed: true }], ['Investigate the delayed queue', { priority: 0, type: 'bug', labels: ['mail'] }],
  ['Archive mailboxes of former staff', { priority: 3, type: 'chore' }],
])

// ---- knowledge base (crates/kb/src/changes.rs) ----
const fact = (id, host, key, value, at, extra = {}) => ({ id, host_id: host, key, value, collector: extra.collector ?? 'linux.identity', command: extra.command ?? `read ${key}`, collected_at: at, confidence: extra.confidence ?? 'read', ...(extra.supersedes ? { supersedes: extra.supersedes } : {}) })
function knowledge(pairs) {
  let seq = 0
  return pairs.map(([system, kind, body, at]) => ({ seq: ++seq, at, system_id: system, kind, ...body }))
}
const added = (system, n, host, key, value, at, extra) => [system, 'fact_added', { fact_id: F(n), host_id: host, fact: fact(F(n), host, key, value, at, extra) }, at]
// A fact an agent recorded during its work (change kind `agent_fact_added`): its basis, the channel and session it was
// learned over and its author `<cli>:<conversation>`. The page shows it beside the collectors' facts.
const agentAdded = (system, n, host, key, value, at, extra = {}) => [system, 'agent_fact_added', { fact_id: F(n), host_id: host, fact: { id: F(n), host_id: host, subject: extra.subject ?? 'service', key, value, basis: extra.basis ?? `checked ${key} on the host`, protocol: extra.channel ?? 'ssh', session: extra.session === undefined ? 'ai-web1' : extra.session, author: extra.author ?? 'claude:2b7e41c9-preview', recorded_at: at } }, at]
const kbA = knowledge([
  added(NIL, 90, H(9), 'net.hostname', 'unplaced.example.test', '2026-11-20T12:00:00Z'),
  added(S1, 1, H(1), 'os.release.id', 'debian', '2026-11-20T12:01:00Z', { command: 'cat /etc/os-release' }),
  added(S1, 2, H(1), 'os.release.version_id', '12', '2026-11-20T12:01:00Z', { command: 'cat /etc/os-release' }),
  added(S1, 3, H(1), 'net.hostname', 'web1.example.test', '2026-11-20T12:02:00Z', { command: 'hostname -f' }),
  added(S1, 4, H(1), 'net.addresses', ['192.0.2.10', '2001:db8::10'], '2026-11-20T12:02:00Z', { command: 'ip -br addr', collector: 'linux.network' }),
  added(S1, 5, H(1), 'hw.cpu.count', 8, '2026-11-20T12:03:00Z', { command: 'nproc', collector: 'linux.hardware' }),
  added(S1, 6, H(1), 'hw.memory.total_mb', 32100, '2026-11-20T12:03:00Z', { command: 'free -m', collector: 'linux.hardware' }),
  added(S1, 7, H(1), 'svc.nginx.enabled', true, '2026-11-20T12:04:00Z', { command: 'systemctl is-enabled nginx', collector: 'linux.services' }),
  added(S1, 8, H(1), 'svc.backup.schedule', '02:30 daily', '2026-11-20T12:04:00Z', { command: 'systemctl list-timers backup.timer', collector: 'linux.services', confidence: 'to_confirm' }),
  [S1, 'fact_superseded', { fact_id: F(9), host_id: H(1), supersedes: F(2), fact: fact(F(9), H(1), 'os.release.version_id', '13', '2026-12-02T09:00:00Z', { command: 'cat /etc/os-release', supersedes: F(2) }) }, '2026-12-02T09:00:00Z'],
  added(S1, 10, H(1), 'svc.legacy-ftp.enabled', true, '2026-11-20T12:05:00Z', { command: 'systemctl is-enabled vsftpd', collector: 'linux.services' }),
  [S1, 'fact_gone', { fact_id: F(10), host_id: H(1), key: 'svc.legacy-ftp.enabled', collector: 'linux.services', gone_at: '2026-12-03T09:00:00Z' }, '2026-12-03T09:00:00Z'],
  added(S1, 11, H(2), 'os.release.id', 'debian', '2026-11-21T12:01:00Z', { command: 'cat /etc/os-release' }),
  added(S1, 12, H(2), 'os.release.version_id', '12', '2026-11-21T12:01:00Z', { command: 'cat /etc/os-release' }),
  added(S1, 13, H(2), 'net.hostname', 'db1.example.test', '2026-11-21T12:02:00Z', { command: 'hostname -f' }),
  added(S1, 14, H(2), 'svc.postgresql.version', '17.2', '2026-11-21T12:03:00Z', { command: 'psql --version', collector: 'linux.services' }),
  [S1, 'host_placed', { document_id: `host:${H(9)}`, host_id: H(9), from_system_id: NIL }, '2026-11-22T08:00:00Z'],
  [S1, 'note_added', { document_id: `system:${S1}`, note_id: 'note-1', note: { id: 'note-1', document_id: `system:${S1}`, kind: 'observation', text: 'Backups run at night and take about forty minutes.', basis: 'systemctl list-timers backup.timer', author: 'operator-a', created_at: '2026-11-22T09:00:00Z', refs: ['svc.backup.schedule'] } }, '2026-11-22T09:00:00Z'],
  [S1, 'note_added', { document_id: `system:${S1}`, note_id: 'note-2', note: { id: 'note-2', document_id: `system:${S1}`, kind: 'conclusion', text: 'The web host can be restarted during the day; the database host only in the maintenance window.\u200B', basis: 'agreed with \u202Erenwo eht', author: 'operator-a', created_at: '2026-11-23T09:00:00Z', refs: [] } }, '2026-11-23T09:00:00Z'],
  [S1, 'document_regenerated', { document_id: `system:${S1}`, sha256: sha('preview document version 1'), bytes: 1840 }, '2026-11-23T09:05:00Z'],
  [S1, 'document_regenerated', { document_id: `system:${S1}`, sha256: sha('preview document version 2'), bytes: 2312 }, '2026-12-02T09:05:00Z'],
  [S1, 'document_regenerated', { document_id: `system:${S1}`, sha256: sha('preview document version 2'), bytes: 2312 }, '2026-12-03T09:05:00Z'],
  [S1, 'document_regenerated', { document_id: `host:${H(1)}`, sha256: sha('preview host document'), bytes: 960 }, '2026-12-03T09:06:00Z'],
  // The agents' facts: one that differs from the collected value (a conflict), one that agrees, and two only an agent knows.
  agentAdded(S1, 40, H(1), 'svc.backup.schedule', '03:00 daily', '2026-12-05T10:15:00Z', { basis: 'systemctl list-timers backup.timer shows the next run at 03:00; the timer was changed on 2026-12-04', subject: 'service' }),
  agentAdded(S1, 41, H(1), 'hw.cpu.count', 8, '2026-12-05T10:16:00Z', { basis: 'nproc', subject: 'hardware' }),
  agentAdded(S1, 42, H(2), 'svc.postgresql.role', 'primary, streams to db2', '2026-12-05T11:02:00Z', { basis: 'pg_stat_replication lists one standby (db2) in streaming state', session: 'ai-db1', author: 'copilot:5d90c3aa-preview' }),
  agentAdded(S1, 43, H(1), 'app.billing.config_path', '/etc/billing/billing.toml', '2026-12-05T10:20:00Z', { basis: 'the unit file \u202Eecivres.gnillib', channel: 'rdp', session: null, subject: 'application' }),
])
const kbRefused = [{ seq: kbA.length + 1, at: '2026-12-04T09:00:00Z', system_id: S1, kind: 'note_added', document_id: `system:${S1}`, note_id: 'note-3', note: { id: 'note-3', document_id: `system:${S1}`, kind: 'conclusion', text: `Token is ${BEARER}`, basis: 'x', author: 'operator-a', created_at: '2026-12-04T09:00:00Z' } }]
const kbB = knowledge([
  added(S2, 20, H(3), 'net.hostname', 'mail1.example.test', '2026-11-24T12:01:00Z', { command: 'hostname -f' }),
  added(S2, 21, H(3), 'os.release.id', 'rocky', '2026-11-24T12:01:00Z', { command: 'cat /etc/os-release' }),
  added(S2, 22, H(3), 'os.release.version_id', '9.5', '2026-11-24T12:01:00Z', { command: 'cat /etc/os-release' }),
  // An agent on station B's core records a fact of mail1 in system 1 (mail1 is placed there too): a fact of another core.
  agentAdded(S1, 44, H(3), 'svc.postfix.relayhost', '[smtp.example.test]:587', '2026-12-06T08:30:00Z', { basis: 'postconf relayhost', session: 'ai-mail1', author: 'claude:91aa07d2-preview' }),
  // The same agent about web1, which station A reported first, as it did the system: the value names its sender.
  agentAdded(S1, 45, H(1), 'svc.nginx.upstream', 'mail1.example.test:8025', '2026-12-06T08:40:00Z', { basis: 'the relay of station B answers for web1', session: 'ai-mail1', author: 'claude:91aa07d2-preview' }),
  added(S3, 30, H(4), 'net.hostname', 'files1.example.test', '2026-11-26T12:01:00Z', { command: 'hostname', collector: 'windows.identity' }),
  added(S3, 31, H(4), 'os.caption', 'Windows Server 2025 Standard', '2026-11-26T12:01:00Z', { command: 'Get-CimInstance Win32_OperatingSystem', collector: 'windows.identity' }),
  added(S3, 32, H(5), 'net.hostname', 'files2.example.test', '2026-11-26T12:05:00Z', { command: 'hostname', collector: 'windows.identity' }),
  [S2, 'document_regenerated', { document_id: `system:${S2}`, sha256: sha('preview mail document'), bytes: 1210 }, '2026-11-24T12:10:00Z'],
])

// ---- registry of systems and hosts (crates/feed/src/registry.rs) ----
// System 1 and 2 are named by the stations that made them; system 3 has knowledge and no registry entry (an older
// application), so the pages show its identifier. Station B then attaches to system 1 and places its mail host in it
// too (one host record in two systems), makes a second system with the same prefix (a prefix collision), and records
// the mail host a second time in it (another record of the same machine: "also in", information).
// Clones (job-7t6): station A records web2, a copy of web1's disk image (web1's SSH host key) that also carries db1's
// RDP certificate, and in a system of its own that operator B cannot read, build7 with mail1's SSH host key. The
// manager sees every clone by name; operator B sees build7 only counted ("1 other host"). The mail archive of station A has the
// prefix of operator B's mail relay, and operator B cannot read it: the registry says that there is such a system, not which.
const S5 = '55555555-5555-4555-8555-555555555555'
const S6 = '66666666-6666-4666-8666-666666666666'
const S8 = '88888888-8888-4888-8888-888888888888'
const fingerprint = (label) => ({ kind: 'ssh-host-key', algorithm: 'ED25519', value: `SHA256:${Buffer.from(`preview-fake-fingerprint-${label}`).toString('base64').replace(/=+$/, '')}` })
const certificate = (label) => ({ kind: 'rdp-certificate', algorithm: null, value: `SHA256:${Buffer.from(`preview-fake-certificate-${label}`).toString('base64').replace(/=+$/, '')}` })
function registry(entries) {
  let seq = 0
  return entries.map(([kind, body, at]) => ({ seq: ++seq, at, kind, ...body }))
}
const registryA = registry([
  ['system_created', { system_id: S1, name: 'Billing', prefix: 'bil', areas: ['finance', 'eu-west'], created_by: 'operator-a' }, '2026-11-20T11:00:00.000Z'],
  ['host_created', { host_id: H(1), machine_name: 'web1', address: 'web1.example.test:22', fingerprints: [fingerprint('web1')] }, '2026-11-20T11:01:00.000Z'],
  ['host_assigned', { host_id: H(1), system_id: S1 }, '2026-11-20T11:02:00.000Z'],
  ['host_address_added', { host_id: H(1), address: '192.0.2.10:22' }, '2026-11-20T11:03:00.000Z'],
  ['host_created', { host_id: H(2), machine_name: 'db1', address: 'db1.example.test:22', fingerprints: [fingerprint('db1'), certificate('db1')] }, '2026-11-21T11:01:00.000Z'],
  ['host_given_name_set', { host_id: H(2), given_name: 'Billing database' }, '2026-11-21T11:02:00.000Z'],
  ['host_assigned', { host_id: H(2), system_id: S1 }, '2026-11-21T11:02:00.000Z'],
  ['host_created', { host_id: H(6), machine_name: 'web2', address: 'web2.example.test:22', fingerprints: [fingerprint('web1'), certificate('db1')] }, '2026-11-22T11:01:00.000Z'],
  ['host_assigned', { host_id: H(6), system_id: S1 }, '2026-11-22T11:02:00.000Z'],
  ['system_created', { system_id: S6, name: 'Build farm', prefix: 'bld', areas: ['engineering', 'ci', 'eu-west'], created_by: 'operator-a' }, '2026-11-23T11:00:00.000Z'],
  ['host_created', { host_id: H(7), machine_name: 'build7', address: 'build7.example.test:22', fingerprints: [fingerprint('mail1')] }, '2026-11-23T11:01:00.000Z'],
  ['host_assigned', { host_id: H(7), system_id: S6 }, '2026-11-23T11:02:00.000Z'],
  ['system_created', { system_id: S8, name: 'Mail archive', prefix: 'ml', areas: ['infrastructure'], created_by: 'operator-a' }, '2026-11-24T11:30:00.000Z'],
])
const registryRefused = [{ seq: registryA.length + 1, at: '2026-12-04T10:00:00.000Z', kind: 'system_renamed', system_id: S1, name: `Billing ${BEARER}` }]
const registryB = registry([
  ['system_created', { system_id: S2, name: 'Mail relay', prefix: 'ml', area: 'infrastructure', created_by: 'operator-b' }, '2026-11-24T11:00:00.000Z'],
  ['host_created', { host_id: H(3), machine_name: 'mail1', address: 'mail1.example.test:22', fingerprints: [fingerprint('mail1')] }, '2026-11-24T11:01:00.000Z'],
  ['host_assigned', { host_id: H(3), system_id: S2 }, '2026-11-24T11:02:00.000Z'],
  ['system_adopted', { system_id: S1, name: 'Billing', prefix: 'bil', areas: ['finance', 'eu-west'], created_by: 'operator-b' }, '2026-12-01T09:01:00.000Z'],
  ['host_assigned', { host_id: H(3), system_id: S1 }, '2026-12-01T09:02:00.000Z'],
  ['system_created', { system_id: S5, name: 'Billing (second station)', prefix: 'bil', area: null, created_by: 'operator-b' }, '2026-12-02T09:00:00.000Z'],
  ['host_created', { host_id: H(13), machine_name: 'MAIL1', address: 'mail1.example.test:22', fingerprints: [fingerprint('mail1')] }, '2026-12-02T09:01:00.000Z'],
  ['host_assigned', { host_id: H(13), system_id: S5 }, '2026-12-02T09:02:00.000Z'],
])

// ---- upload ----
await send(devA, 'registry', registryA)
await send(devA, 'registry', registryRefused)
await send(devB, 'registry', registryB)
// A device downloads the description of a system another station made (the attach of the application): the server
// records who downloaded which system, from which device and when.
const download = async (dev, system) => must(await http('GET', `/api/sync/registry/systems/${system}`, { headers: { authorization: `Bearer ${dev.token}` } }), `download of ${system}`)
await download(devB, S1)
await download(devA2, S2)
await send(devA, 'incidents', incidentsA)
await send(devA2, 'incidents', incidentsA2)
await send(devB, 'incidents', incidentsB)
await send(devA, 'audit', auditA)
await send(devA2, 'audit', auditA2)
await send(devB, 'audit', auditB)
await send(devOld, 'audit', auditOld)
await send(devCore, 'audit', auditCore)
await send(devA, 'beads', beadsA)
await send(devA, 'beads', beadsRefused)
await send(devB, 'beads', beadsB)
await send(devA, 'kb', kbA)
await send(devA, 'kb', kbRefused)
await send(devB, 'kb', kbB)
// ---- Kubernetes clusters and cloud accounts (job-iwj4.12) ----
// Station A uploads the items the application itself writes (tests/fixtures/cluster-items.json: a cluster in two systems, a
// cluster of an unconfirmed identity, an AWS account), then what the collectors read (the keys of
// partnerit-app/crates/kb/src/collect/kubernetes.rs and aws.rs), further records with the same identifier or address, and the
// contexts of its cores in every state. Station B adopted only the billing system: its operator reads one of the two.
const R = (n) => `f01d0000-0000-4000-8000-0000000001${pad(n)}`
const again = (dev, stream, items) => items.map((item, i) => ({ ...item, seq: dev.next[stream] + i }))
const UID = recorded.registry.find((item) => item.host_id === CLUSTER && item.kind === 'host_created').fingerprints
await send(devA, 'registry', again(devA, 'registry', [...recorded.registry, ...registry([
  ['host_created', { host_id: R(1), record_kind: 'cluster', provider: 'aws', machine_name: 'prod-eu-restored', address: 'api.restore-test.example.test:6443', fingerprints: UID }, '2026-12-14T10:00:00.000Z'],
  ['cluster_authority_added', { host_id: R(1), authority: 'SHA256:fake-authority-restored' }, '2026-12-14T10:00:01.000Z'],
  ['host_created', { host_id: R(2), record_kind: 'cluster', provider: null, machine_name: 'prod-eu-over-vpn', address: 'api.prod-eu.example.test:6443', fingerprints: [] }, '2026-12-13T10:00:00.000Z'],
  ['cluster_authority_added', { host_id: R(2), authority: 'SHA256:fake-authority-one' }, '2026-12-13T10:00:01.000Z'],
  ['host_created', { host_id: R(3), record_kind: 'cluster', provider: 'aws', machine_name: 'prod-eu-2025', address: 'api.prod-eu.example.test:6443', fingerprints: [{ kind: 'k8s-cluster', algorithm: 'UID', value: `SHA256:${sha('preview: the cluster before it was rebuilt')}` }] }, '2026-11-02T10:00:00.000Z'],
  ['host_created', { host_id: R(4), record_kind: 'cluster', provider: 'gcp', machine_name: 'gke_example-analytics-project_europe-west1_analytics-batch-processing', address: '203.0.113.40:443', fingerprints: [{ kind: 'k8s-cluster', algorithm: 'UID', value: `SHA256:${sha('preview: the analytics cluster')}` }] }, '2026-12-10T10:00:00.000Z'],
  ['host_assigned', { host_id: R(4), system_id: S1 }, '2026-12-10T10:00:01.000Z'],
  ['placement_scope_set', { host_id: R(4), system_id: S1, scope: { namespaces: ['billing-reports', 'billing-exports-nightly', 'billing-sandbox'] } }, '2026-12-10T10:00:02.000Z'],
  ['production_mark_set', { host_id: R(4), system_id: S1, mark: 'suggested' }, '2026-12-10T10:00:03.000Z'],
])]))
await send(devB, 'registry', again(devB, 'registry', registry([['system_adopted', { system_id: BILLING, name: 'Example billing', prefix: 'bil2', area: null, created_by: 'operator-b' }, '2026-12-16T10:20:00.000Z']])))
// Attaching to the system downloads its description, and with that operator B may read it.
await download(devB, BILLING)

let factNumber = 0
const seen = (system, host, collector, command, at, values) => Object.entries(values).map(([key, value]) => {
  const id = `f01d0000-0000-4000-8000-00000001${pad(++factNumber, 4)}`
  return [system, 'fact_added', { fact_id: id, host_id: host, fact: { id, host_id: host, key, value, collector, command, collected_at: at, confidence: 'read' } }, at]
})
// The ways into a machine as a person entered them on their core, with what an agent added: a route that waits for a confirmation
// while its address does not, a whole way that waits, and a value passed on for somebody else.
const PERSON = { author: `user:${accounts.operatorA.id}`, basis: 'entered in the application', channel: 'local', session: null }
const AT = '2026-12-06T09:10:00Z'
await send(devA, 'kb', again(devA, 'kb', knowledge([
  agentAdded(S1, 60, H(1), 'access.ssh[22].port', 22, AT, PERSON),
  agentAdded(S1, 61, H(1), 'access.ssh[22].account', 'deploy', AT, PERSON),
  agentAdded(S1, 62, H(1), 'access.vnc[console].address', 'web1.example.test', AT, PERSON),
  agentAdded(S1, 63, H(1), 'access.vnc[console].display', 1, AT, PERSON),
  agentAdded(S1, 64, H(1), 'access.vnc[console].via', 'jump@gw.example.test:22', AT, { basis: 'ssh -L to the display answered through gw' }),
  agentAdded(S1, 65, H(1), 'access.web[panel].url', 'https://web1.example.test:8443/', AT, { basis: 'the panel answers on 8443', author: 'codex:7c11d0aa-preview' }),
  agentAdded(S1, 66, H(2), 'access.ssh[2222].port', 2222, AT, { ...PERSON, author: 'user:somebody-else' }),
  [S1, 'note_added', { document_id: `system:${S1}`, note_id: 'note-4', note: { id: 'note-4', document_id: `system:${S1}`, kind: 'observation', text: 'The panel is reached only from the office network.', basis: null, author: PERSON.author, created_at: AT, refs: [] } }, AT],
])))
const way = (protocol, id, host, at, values) => seen(NIL, host, protocol === 'k8s' ? 'connection.k8s' : 'connection.cloud', protocol === 'k8s' ? 'kubectl config view' : 'aws sts get-caller-identity', at, Object.fromEntries(Object.entries(values).map(([field, value]) => [`access.${protocol}[${id}].${field}`, value])))
const K1 = '2026-12-16T09:40:00.000Z'
const panel = (n, host, id, values, author = PERSON.author) => Object.entries(values).map(([field, value], i) => agentAdded(NIL, n + i, host, `access.web[${id}].${field}`, value, K1, { ...PERSON, author }))
await send(devA, 'kb', again(devA, 'kb', [...recorded.kb, ...knowledge([
  ...seen(NIL, CLUSTER, 'k8s.cluster', 'kubectl version -o json', K1, {
    'k8s.version': 'v1.37.2', 'k8s.distribution': 'eks', 'k8s.ns.count': 14, 'k8s.cloud.account': '123456789012', 'k8s.cloud.record': ACCOUNT, 'k8s.cloud.cluster': 'prod-eu', 'k8s.cloud.region': 'eu-central-1',
    'k8s.storageclass[gp3]': 'ebs.csi.aws.com, default, expandable', 'k8s.storageclass[efs-shared]': 'efs.csi.aws.com',
    'k8s.ingressclass[nginx].controller': 'k8s.io/ingress-nginx', 'k8s.ingressclass[nginx].default': true,
    'k8s.api[argoproj.io].kinds': ['Application', 'AppProject'], 'k8s.api[cert-manager.io].kinds': ['Certificate', 'ClusterIssuer'],
  }),
  ...seen(SHOP, CLUSTER, 'k8s.workloads', 'kubectl get deployments,statefulsets,daemonsets,cronjobs -n shop', K1, {
    'ns[shop].exists': true, 'ns[shop].workload_count': 4, 'ns[shop].host_count': 2, 'ns[shop-jobs].exists': true, 'ns[shop-jobs].workload_count': 1, 'ns[shop-jobs].host_count': 0,
    'ns[shop].workload[deploy/web]': ['registry.example.test/shop/web:2.14.1'], 'ns[shop].workload[deploy/web].containers': 1, 'ns[shop].workload[deploy/web].owner': 'argocd:shop',
    'ns[shop].workload[deploy/checkout-payment-gateway]': ['registry.example.test/shop/checkout-payment-gateway:1.9.0', 'registry.example.test/mesh/proxy:1.27'], 'ns[shop].workload[deploy/checkout-payment-gateway].containers': 2, 'ns[shop].workload[deploy/checkout-payment-gateway].owner': 'argocd:shop',
    'ns[shop].workload[sts/redis]': ['docker.io/library/redis:8.2'], 'ns[shop].workload[sts/redis].containers': 1, 'ns[shop].workload[sts/redis].owner': 'helm:shop-redis',
    'ns[shop].workload[ds/log-agent]': 'unknown image', 'ns[shop].workload[ds/log-agent].containers': 1,
    'ns[shop-jobs].workload[cronjob/nightly-report]': ['registry.example.test/shop/report:0.8'], 'ns[shop-jobs].workload[cronjob/nightly-report].containers': 1, 'ns[shop-jobs].workload[cronjob/nightly-report].owner': 'flux:apps/shop-jobs',
    'ns[shop].gitops[argocd:shop]': 'https://git.example.test/shop/deploy.git', 'ns[shop].gitops[argocd:shop].path': 'overlays/prod', 'ns[shop].gitops[argocd:shop].automated': true, 'ns[shop].gitops[argocd:shop].self_heal': true,
    'ns[shop-jobs].gitops[flux:apps/shop-jobs]': 'https://git.example.test/shop/jobs.git', 'ns[shop-jobs].gitops[flux:apps/shop-jobs].path': './prod', 'ns[shop-jobs].gitops[flux:apps/shop-jobs].suspended': true,
    'ns[shop].host[shop.example.test]': ['web'], 'ns[shop].host[shop.example.test].via': 'ingress/web', 'ns[shop].host[shop.example.test].class': 'nginx',
    'ns[shop].host[pay.shop.example.test]': ['checkout-payment-gateway'], 'ns[shop].host[pay.shop.example.test].via': 'httproute/pay',
  }),
  ...seen(SHOP, ACCOUNT, 'cloud.resources', 'aws resourcegroupstaggingapi get-resources', K1, {
    'region[eu-central-1].resource[eks:cluster/prod-eu].arn': 'arn:aws:eks:eu-central-1:123456789012:cluster/prod-eu', 'region[eu-central-1].resource[eks:cluster/prod-eu].version': '1.37',
    'region[eu-central-1].resource[eks:cluster/prod-eu].endpoint': 'https://api.prod-eu.example.test:6443', 'region[eu-central-1].resource[eks:cluster/prod-eu].created': '2026-02-11T08:00:00Z', 'region[eu-central-1].resource[eks:cluster/prod-eu].tags': ['Project=shop-example'],
    'region[eu-central-1].resource[rds:db/shop-main]': 'rds:eu-central-1:db:shop-main', 'region[eu-central-1].resource[rds:db/shop-main].tags': ['Project=shop-example', 'Backup=daily'],
    'region[eu-central-1].resource[s3:shop-example-assets]': 's3:::shop-example-assets', 'region[eu-central-1].resource[s3:shop-example-assets].tags': ['Project=shop-example'],
  }),
  ...seen(NIL, ACCOUNT, 'cloud.identity', 'aws sts get-caller-identity', K1, { 'cloud.account': '123456789012', 'cloud.partition': 'aws', 'cloud.alias': 'example-shop' }),
  ...seen(SHOP, WEB, 'linux.identity', 'hostname -f', K1, { 'net.hostname': 'web01.example.test', 'os.release.id': 'debian' }),
  ...seen(NIL, R(4), 'k8s.cluster', 'kubectl version -o json', K1, { 'k8s.version': 'v1.36.0-gke.1200', 'k8s.distribution': 'gke', 'k8s.ns.count': 31 }),
  ...seen(S1, R(4), 'k8s.workloads', 'kubectl get namespace', K1, { 'ns[billing-reports].exists': true, 'ns[billing-reports].workload_count': 2, 'ns[billing-sandbox].exists': false }),
  ...way('k8s', 'prod-eu-jump', CLUSTER, '2026-12-15T07:00:00.000Z', { core: 'ops-a@jump01.dc1.example.test (core-bbbb1111)', config: '~/.kube/prod', context: 'arn:aws:eks:eu-central-1:123456789012:cluster/prod-eu', identity: 'arn:aws:sts::123456789012:assumed-role/shop-deployer/ops-a', login: 'sso', rights: 'shop: admin; cluster: limited', state: 'login_expired', verified_at: '2026-12-15T07:00:00.000Z' }),
  ...way('k8s', 'prod-eu-old', CLUSTER, '2026-12-02T07:00:00.000Z', { core: 'operator-a@ws-a.office.example.test (core-cccc2222)', config: '~/.kube/config', context: 'prod', state: 'moved', verified_at: '2026-12-02T07:00:00.000Z' }),
  ...way('cloud', 'shop-aws-sso', ACCOUNT, K1, { core: 'ops@ws (core-aaaa0000)', config: '~/.aws/config', profile: 'shop-prod', region: 'eu-central-1', identity: 'arn:aws:sts::123456789012:assumed-role/ReadOnly/alice', login: 'sso', state: 'ok', verified_at: K1 }),
  ...way('k8s', 'dev', DEV, '2026-12-16T09:00:00.000Z', { core: 'ops@ws (core-aaaa0000)', config: '~/.kube/config', context: 'dev', state: 'unreachable', verified_at: '2026-12-16T09:00:00.000Z' }),
  ...[SHOP, BILLING].map((system) => [system, 'document_regenerated', { document_id: `system:${system}`, sha256: sha(`preview document of ${system}`), bytes: 1400 }, '2026-12-16T10:01:00.000Z']),
  // What an agent recorded otherwise than the collectors: the tables of the cluster show both.
  agentAdded(SHOP, 67, CLUSTER, 'ns[shop].gitops[argocd:shop].self_heal', false, K1, { basis: 'argocd app get shop shows selfHeal: false', subject: 'cluster' }),
  agentAdded(SHOP, 68, CLUSTER, 'ns[shop-jobs].exists', false, K1, { basis: 'kubectl get namespace shop-jobs: NotFound', subject: 'cluster' }),
  agentAdded(NIL, 69, CLUSTER, 'k8s.storageclass[gp3]', 'ebs.csi.aws.com, expandable', K1, { basis: 'the annotation of the default class is on efs-shared', subject: 'cluster' }),
  // The web panels reached through the cluster and through the account: as the person entered them, one that a connection confirmed, and
  // one with long names. Operator B adds one of the billing namespace further down.
  ...panel(70, CLUSTER, 'grafana', { url: 'http://kube-prometheus-stack-grafana.monitoring:3000/', kubernetes: 'monitoring/service/kube-prometheus-stack-grafana:3000', product: 'Grafana', label: 'Metrics of the production cluster', account: 'viewer' }),
  ...panel(75, CLUSTER, 'argocd', { url: 'https://argocd-server.argocd/', kubernetes: 'argocd/service/argocd-server:443', product: 'Argo CD' }),
  ...seen(NIL, CLUSTER, 'connection.web', 'connected from the application', K1, { 'access.web[argocd].url': 'https://argocd-server.argocd/', 'access.web[argocd].last_used': '2026-12-16' }),
  ...panel(80, ACCOUNT, 'db-admin', { url: 'http://db-admin.internal.example.test:5050/', aws_ssm: 'i-0123456789abcdef0/db-admin.internal.example.test:5050', product: 'pgAdmin' }),
  [SHOP, 'document_regenerated', { document_id: `host:${CLUSTER}`, sha256: sha('preview document of the cluster'), bytes: 2100 }, '2026-12-16T10:01:30.000Z'],
])]))
await send(devB, 'kb', again(devB, 'kb', knowledge([
  ...seen(BILLING, CLUSTER, 'k8s.workloads', 'kubectl get deployments,statefulsets,daemonsets,cronjobs -n billing', '2026-12-16T09:10:00.000Z', {
    'ns[billing].exists': true, 'ns[billing].workload_count': 2, 'ns[billing].host_count': 1,
    'ns[billing].workload[deploy/invoices]': ['registry.example.test/billing/invoices:3.1'], 'ns[billing].workload[deploy/invoices].containers': 1, 'ns[billing].workload[deploy/invoices].owner': 'argocd:billing',
    'ns[billing].workload[cronjob/month-end]': ['registry.example.test/billing/month-end:1.0'], 'ns[billing].workload[cronjob/month-end].containers': 1,
    'ns[billing].gitops[argocd:billing]': 'https://git.example.test/billing/deploy.git', 'ns[billing].gitops[argocd:billing].automated': false,
    'ns[billing].host[billing.example.test]': ['invoices'], 'ns[billing].host[billing.example.test].via': 'ingress/invoices', 'ns[billing].host[billing.example.test].class': 'nginx',
  }),
  ...way('k8s', 'prod-eu-b', CLUSTER, '2026-12-16T09:05:00.000Z', { core: 'operator-b@lt-b.office.example.test (core-dddd3333)', config: '~/.kube/config', context: 'prod-eu-billing', identity: 'operator-b', login: 'unknown', rights: 'billing: edit; shop: none; cluster: none', state: 'ok', verified_at: '2026-12-16T09:05:00.000Z' }),
  ...panel(85, CLUSTER, 'invoices-admin', { url: 'http://invoices-admin.billing:8080/', kubernetes: 'billing/service/invoices-admin:8080', label: 'Invoices, administration' }, `user:${accounts.operatorB.id}`),
  [BILLING, 'document_regenerated', { document_id: `system:${BILLING}`, sha256: sha('preview document of billing, station B'), bytes: 1500 }, '2026-12-16T10:21:00.000Z'],
])))

// A repeat of a stored number with different content: the intake keeps the first one and raises a conflict flag.
{
  const payload = { ...incidentsB[0], occurrences: 99 }
  must(await http('POST', '/api/sync/batch', { headers: { authorization: `Bearer ${devB.token}` }, json: { v: 1, stream: 'incidents', items: [{ number: 1, sha256: sha(payload), payload }] } }), 'the conflicting repeat')
}

// ---- states of accounts and devices ----
must(await http('POST', `/api/admin/users/${accounts.banned.id}/ban`, { jar: admin, ip: '10.0.0.1', json: { reason: 'preview: left the team' } }), 'ban')
must(await http('POST', `/api/admin/devices/${devOld.deviceId}/revoke`, { jar: admin, ip: '10.0.0.1', json: {} }), 'revoke')
must(await http('DELETE', `/api/admin/users/${departed.id}`, { jar: admin, ip: '10.0.0.1' }), 'delete the departed user')
// The manager revokes the key of operator A's laptop application: the list of keys names who did it.
{
  const keys = must(await http('GET', `/api/admin/users/${accounts.operatorA.id}/window-keys`, { jar: admin }), 'the keys of operator A').data.items
  const laptop = keys.find((key) => key.firstLoginDevice === devA.deviceId)
  if (!laptop) throw new Error('the laptop key of operator A is missing')
  const manager = await signIn(accounts.manager.email, USER_PASSWORD, accounts.manager.secret)
  must(await http('POST', `/api/admin/window-keys/${laptop.id}/revoke`, { jar: manager, ip: '10.0.0.1', json: {} }), 'revoke the laptop key')
}

// ---- workspaces ----
// Two: a client, and a smaller one inside it. The billing system is in the inner one, with the second
// system of its prefix (a collision counts only within one workspace), and the shop in the outer one. A second "Build farm"
// there has the name and the prefix of one that is in no workspace: no collision, and the pages name both with their place.
// The other systems are in none, so the lists show both. An agent was started in the inner one: its records are found through
// its conversation, also the call that names no system.
// The item names its workspace in `system_id` too, as the application writes it for a server that predates workspaces.
const workspaceMade = (id, name, parent, at) => ['workspace_created', { system_id: id, workspace_id: id, name, parent_id: parent, created_by: 'operator-a' }, at]
await send(devA, 'registry', again(devA, 'registry', registry([
  workspaceMade(WS_CLIENT, 'Client Aurora', null, '2026-12-16T10:30:00.000Z'),
  workspaceMade(WS_PRODUCTION, 'Production', WS_CLIENT, '2026-12-16T10:31:00.000Z'),
  ['system_workspace_set', { system_id: S1, workspace_id: WS_PRODUCTION }, '2026-12-16T10:32:00.000Z'],
  ['system_workspace_set', { system_id: S5, workspace_id: WS_PRODUCTION }, '2026-12-16T10:32:30.000Z'],
  ['system_created', { system_id: S7, name: 'Build farm', prefix: 'bld', area: null, created_by: 'operator-a' }, '2026-12-16T10:34:00.000Z'],
  ['system_workspace_set', { system_id: S7, workspace_id: WS_CLIENT }, '2026-12-16T10:34:30.000Z'],
  ['system_workspace_set', { system_id: SHOP, workspace_id: WS_CLIENT }, '2026-12-16T10:33:00.000Z'],
])))

const state = {
  base: B,
  accounts,
  devices: { a: devA.deviceId, a2: devA2.deviceId, b: devB.deviceId, old: devOld.deviceId, banned: devBanned.deviceId, departed: devDeparted.deviceId, departed2: devDeparted2.deviceId, core: devCore.deviceId, backup: devBackup.deviceId, lab: devLab },
  systems: { s1: S1, s2: S2, s3: S3, s5: S5, s6: S6, unassigned: NIL, shop: SHOP, billing: BILLING },
  records: { cluster: CLUSTER, unconfirmed: DEV, account: ACCOUNT },
  hosts: { h1: H(1), h2: H(2), h3: H(3) },
  workspaces: { client: WS_CLIENT, production: WS_PRODUCTION },
  database: DB1,
  brokenRecord: 4,
  /** Its text holds a direction mark and a zero-width character. */
  hiddenRecord: auditA.length - 1,
  refusedRecord: auditA.length,
  withheldRecord: 21,
}
writeFileSync(STATE_FILE, JSON.stringify(state, null, 2) + '\n', { mode: 0o600 })
console.log(`preview data loaded: ${Object.keys(accounts).length} accounts, 10 devices (2 of a deleted user, 2 on jumphosts, 1 signed in by delegation, 1 with an unused delegation), ${incidentsA.length + incidentsA2.length + incidentsB.length} incident items, ${auditA.length + auditA2.length + auditB.length + auditOld.length + auditCore.length} audit records`)
