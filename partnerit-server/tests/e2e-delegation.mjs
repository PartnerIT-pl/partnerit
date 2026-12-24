// Single sign-on by delegation (POST /api/auth/device/delegate, server/lib/delegation.ts): a signed-in core asks for a
// one-time code for another core of the same user, and that core redeems it at the standard token endpoint with its own
// PKCE verifier. Runs against a production build (tests/e2e-delegation.sh or tests/e2e.sh); the server must run with
// DELEGATION_MAX_TICKET_AGE_SECONDS=20 (DELEGATION_AGE below). One PASS/FAIL line per assertion. Visibly fake credentials only.
//
// It also fails loudly when a library update changes the format of the stored code: the first section is a full
// delegation and refresh through the library's own token endpoint.
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { ADMIN_EMAIL, ADMIN_PASSWORD, USER_PASSWORD } from './lib/fake.mjs'
import { makeClient, RES } from './lib/client.mjs'

const B = process.env.E2E_BASE_URL
const PG = process.env.E2E_PG_CONTAINER
const DELEGATION_AGE = 20 // seconds: the server's DELEGATION_MAX_TICKET_AGE_SECONDS
const ADMIN_SECRET = readFileSync(process.env.E2E_ADMIN_TOTP_FILE, 'utf8').trim()
let fails = 0
const check = (ok, message, detail = '') => { console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`); if (!ok) fails++ }
const sql = (query) => execFileSync('docker', ['exec', PG, 'psql', '-U', 'postgres', '-d', 'partnerit_test', '-Atc', query]).toString().trim()
const { http, signIn, createUser, login, freshIp } = makeClient(B)
const claims = (jwt) => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString())
const pkce = () => { const verifier = randomBytes(32).toString('base64url'); return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') } }
const bearer = (token) => ({ authorization: `Bearer ${token}` })
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

const register = async (name) => (await http('POST', '/api/auth/device/register', { json: { name, host: 'host.example.invalid', account: 'ops' } })).data.device_id
// A window key pair, as the window makes it: Ed25519, the public key as raw base64url.
const windowKeyPair = () => { const { publicKey, privateKey } = generateKeyPairSync('ed25519'); return { pub: publicKey.export({ format: 'jwk' }).x, priv: privateKey } }
const WK = windowKeyPair() // the key of the test workstation: every core below logs in through it
const message = (caller, target, challenge, signedAt) => Buffer.from(`partnerit-delegation-v1\n${caller}\n${target}\n${challenge}\n${signedAt}`)
const nowSeconds = () => Math.floor(Date.now() / 1000)
/** The window's part of a delegation request. `over` changes what is signed, `with_` the key that signs, `as` the key that is sent. */
const signature = (token, clientId, challenge, { over = {}, with_ = WK, as = WK.pub, signedAt = nowSeconds() } = {}) => {
  const caller = token && token.includes('.') ? (claims(token).device_id ?? '') : ''
  const signed = message(over.caller ?? caller, over.target ?? clientId, over.challenge ?? challenge, over.signedAt ?? signedAt)
  return { window_key: as, signature: sign(null, signed, with_.priv).toString('base64url'), signed_at: signedAt }
}
/** A delegation request. `extra.sign` is false for none, or the options of `signature`; every other field of `extra` goes in the body. */
const delegate = (token, clientId, challenge, extra = {}, ip = freshIp()) => {
  const { sign: how, ...rest } = extra
  return http('POST', '/api/auth/device/delegate', { ip, headers: token ? bearer(token) : {}, json: { client_id: clientId, code_challenge: challenge, ...(how === false ? {} : signature(token, clientId, challenge, how)), ...rest } })
}
const redeem = (clientId, code, verifier, extra = {}) => http('POST', '/api/auth/oauth2/token', { form: { grant_type: 'authorization_code', code, code_verifier: verifier, client_id: clientId, resource: RES, ...extra } })
const refresh = (clientId, refreshToken) => http('POST', '/api/auth/oauth2/token', { form: { grant_type: 'refresh_token', refresh_token: refreshToken, client_id: clientId, resource: RES } })
/** A new core of a user, signed in interactively. `tokens` is replaced by `renew`. */
const core = async (name, user) => { const dev = await register(name); return { dev, user, tokens: await login({ deviceId: dev, email: user.email, secret: user.secret, windowKey: WK.pub }) } }
/** What a core does before a delegation: it renews its ticket with its refresh token. */
const renew = async (c) => { const r = await refresh(c.dev, c.tokens.refresh_token); if (r.status !== 200) throw new Error(`renew failed: ${r.status} ${r.text.slice(0, 100)}`); c.tokens = r.data; return c }
const refusal = (message, res, status, error) => check(res.status === status && (error ? res.data?.error === error : true), message, `${res.status} ${res.text.slice(0, 120)}`)
const delegateTo = async (caller, target) => { const p = pkce(); const res = await delegate(caller.tokens.access_token, target, p.challenge); return { ...p, res, code: res.data?.code } }

const adminJar = await signIn(ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_SECRET)
const alice = await createUser(adminJar, 'dlg-alice@example.invalid', ['operator'])
const bob = await createUser(adminJar, 'dlg-bob@example.invalid', ['operator'])

// ---- 1. a full delegation A -> B and the refresh of B ----
const A = await core('core-A', alice)
const cA = claims(A.tokens.access_token)
const devB = await register('core-B')
const pB = pkce()
const issued = await delegate(A.tokens.access_token, devB, pB.challenge)
check(issued.status === 200 && typeof issued.data?.code === 'string' && issued.data.expires_in === 60 && issued.data.resource === RES, 'delegate: 200 with a code that lives 60 s', `${issued.status} ${issued.text.slice(0, 120)}`)
check(JSON.stringify(Object.keys(issued.data ?? {}).sort()) === '["code","expires_in","resource"]', 'delegate: the answer is only {code, expires_in, resource}: no token of any kind goes to the caller', issued.text.slice(0, 120))
const code = issued.data.code
check(sql(`select count(*) from device_delegation where from_client_id = '${A.dev}' and to_client_id = '${devB}' and user_id = '${cA.sub}' and redeemed_at is null`) === '1', 'the device_delegated record (from, to, user, time) is written with the code')
check(sql(`select count(*) from verification where value like '%"delegatedFrom":"${A.dev}"%' and value like '%${devB}%'`) === '1', 'the code is one row of the library\'s verification table')
check(sql(`select count(*) from verification where identifier = '${code}' or value like '%${code}%'`) === '0', 'the plain code appears nowhere in the database (stored hashed)')
check(sql(`select count(*) from device_delegation d join verification v on v.identifier = d.code_hash where d.to_client_id = '${devB}'`) === '1', 'the record names the code by the identifier the library stores it under')

const wrong = await redeem(devB, code, pkce().verifier)
check(wrong.status === 400 && wrong.data?.error === 'invalid_grant', 'a wrong verifier: invalid_grant', `${wrong.status} ${wrong.text.slice(0, 100)}`)
const asCaller = await redeem(A.dev, code, pB.verifier)
check(asCaller.status === 400 && asCaller.data?.error === 'invalid_grant', 'the code redeemed as the delegating core itself: invalid_grant', `${asCaller.status} ${asCaller.text.slice(0, 100)}`)
const withRedirect = await redeem(devB, code, pB.verifier, { redirect_uri: 'http://127.0.0.1:41000/callback' })
check(withRedirect.status === 400, 'a redirect_uri on the token request of a code that has none: refused', `${withRedirect.status}`)
check(sql(`select count(*) from verification v join device_delegation d on d.code_hash = v.identifier where d.to_client_id = '${devB}'`) === '1', 'refused attempts did not spend the code')

const ok = await redeem(devB, code, pB.verifier)
check(ok.status === 200 && !!ok.data?.access_token && !!ok.data?.refresh_token, 'B redeems with its own verifier: access token and refresh token', `${ok.status} ${ok.text.slice(0, 160)}`)
const cB = ok.data?.access_token ? claims(ok.data.access_token) : {}
check(cB.client_id === devB && cB.device_id === devB && cB.sub === cA.sub && [].concat(cB.aud).includes(RES), 'B\'s ticket is B\'s own (client_id, device_id), for the same user, audience ' + RES)
check(JSON.stringify(cB.roles) === JSON.stringify(cA.roles) && cB.name === cA.name, 'the claims (roles, name) are issued as for a normal login')
check(ok.data?.refresh_token !== A.tokens.refresh_token, 'B\'s refresh token is not A\'s')
check(sql(`select user_id from device where client_id = '${devB}'`) === cA.sub && sql(`select first_seen_at is not null from device where client_id = '${devB}'`) === 't', 'B is bound to the user and first seen is set')
check(sql(`select redeemed_at is not null from device_delegation where to_client_id = '${devB}'`) === 't', 'the record is marked redeemed')
check(sql(`select count(*) from device_delegation d join session s on s.id = d.session_id where d.to_client_id = '${devB}'`) === '0', 'the grant\'s session is deleted at redemption')
const reuse = await redeem(devB, code, pB.verifier)
check(reuse.status === 400 && reuse.data?.error === 'invalid_grant', 'the same code again: invalid_grant (single use)', `${reuse.status} ${reuse.text.slice(0, 100)}`)
check((await refresh(devB, ok.data.refresh_token)).status === 400, 'a replay of a spent code revokes what it issued (RFC 6749 4.1.2): B\'s refresh is refused')
// B signs in again below; this section's B has no live family now, so A delegates a second time (the restart case).
await renew(A)
const pB2 = pkce()
const second = await delegate(A.tokens.access_token, devB, pB2.challenge)
const okB2 = await redeem(devB, second.data.code, pB2.verifier)
check(okB2.status === 200, 'a second delegation to B works', `${okB2.status}`)
const rB = await refresh(devB, okB2.data.refresh_token)
check(rB.status === 200 && !!rB.data?.refresh_token && rB.data.refresh_token !== okB2.data.refresh_token && claims(rB.data.access_token).device_id === devB, 'B refreshes: the refresh token rotates and the ticket still names B', `${rB.status} ${rB.text.slice(0, 100)}`)
// one live family per core: a third delegation revokes the family of the second
await renew(A)
const pB3 = pkce()
const third = await delegate(A.tokens.access_token, devB, pB3.challenge)
check(sql(`select count(*) from oauth_refresh_token where client_id = '${devB}' and revoked is null`) !== '0', 'issuing the code does not touch the target\'s live refresh tokens')
const okB3 = await redeem(devB, third.data.code, pB3.verifier)
check(okB3.status === 200, 'a third delegation to B redeems', `${okB3.status}`)
check(sql(`select count(distinct client_id) from oauth_refresh_token where user_id = '${cA.sub}' and revoked is null`) === '2' && sql(`select count(*) from oauth_refresh_token where client_id = '${devB}' and revoked is null and authorization_code_id is distinct from (select code_hash from device_delegation where id = (select id from device_delegation where to_client_id = '${devB}' order by created_at desc limit 1))`) === '0', 'one live refresh family per core (A and B), and B\'s live tokens are those of the last code')
check((await refresh(devB, okB3.data.refresh_token)).status === 200, 'the new family works')
// The library treats a revoked token that is presented again as a replay and ends that client's family: this goes last.
check((await refresh(devB, rB.data.refresh_token)).status === 400, 'the target\'s older refresh family is revoked when a delegated code is redeemed')
check((await refresh(A.dev, A.tokens.refresh_token)).status === 200, 'A\'s own family is untouched')
check(sql(`select count(*) from device_delegation d join session s on s.id = d.session_id where d.redeemed_at is not null`) === '0', 'no grant session is left behind a redeemed delegation')
const list = await http('GET', `/api/admin/devices?q=${devB}`, { jar: adminJar })
const rowB = list.data?.items?.find((item) => item.id === devB)
check(rowB?.signedInThrough?.id === A.dev && rowB.signedInThrough.name === 'core-A', 'the manager\'s device data says "signed in through" the delegating core', JSON.stringify(rowB?.signedInThrough))
const redeemedAtDb = sql(`select to_char(max(redeemed_at) at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS') from device_delegation where to_client_id = '${devB}'`)
check(typeof rowB?.signedInThrough?.redeemedAt === 'string' && rowB.signedInThrough.redeemedAt.startsWith(redeemedAtDb) && rowB.signedInThrough.redeemedAt.endsWith('Z'), '"signed in through" carries the time of the newest redeemed delegation (ISO, UTC)', JSON.stringify(rowB?.signedInThrough))
// The delegation records (GET /api/manager/delegations): the server's own "device_delegated" events.
const dl = await http('GET', `/api/manager/delegations?device=${devB}&state=redeemed`, { jar: adminJar })
const dlItem = dl.data?.items?.[0]
check(dl.status === 200 && dl.data.total >= 1 && dlItem?.kind === 'device_delegated' && dlItem.from?.id === A.dev && dlItem.from.name === 'core-A' && dlItem.to?.id === devB && dlItem.to.name === 'core-B' && dlItem.user?.id === cA.sub && !!dlItem.created_at && !!dlItem.redeemed_at, 'the manager lists the delegation records of a core', dl.text.slice(0, 300))
check(!/code_hash|session_id|codeHash|sessionId/.test(dl.text), 'a delegation record carries neither the code nor its session')
check((await http('GET', `/api/manager/delegations?from_device=${A.dev}&to_device=${devB}`, { jar: adminJar })).data?.items?.every((i) => i.from.id === A.dev && i.to.id === devB), 'the list filters by issuing and target core')
check((await http('GET', `/api/manager/delegations?user=${cA.sub}`, { jar: adminJar })).data?.total >= 3, 'the list filters by user')
check((await http('GET', '/api/manager/delegations?state=nonsense', { jar: adminJar })).status === 400, 'a bad filter value: 400')
const aliceJar = await signIn(alice.email, USER_PASSWORD, alice.secret)
const bobJar = await signIn(bob.email, USER_PASSWORD, bob.secret)
const own = await http('GET', '/api/manager/delegations', { jar: aliceJar })
check(own.status === 200 && own.data.total > 0 && own.data.items.every((i) => i.user.id === cA.sub), 'an operator sees only the delegations of their own user', `${own.status}`)
const bobs = await http('GET', '/api/manager/delegations', { jar: bobJar })
check(bobs.status === 200 && bobs.data.total === 0, 'another operator sees none of them', `${bobs.status} ${bobs.data?.total}`)
check((await http('GET', '/api/manager/delegations', {})).status === 401, 'no session: 401')
const rowA = (await http('GET', `/api/admin/devices?q=${A.dev}`, { jar: adminJar })).data?.items?.find((item) => item.id === A.dev)
check(rowA && rowA.signedInThrough === null, 'a core that signed in interactively has no "signed in through"')

// ---- 2. refusals of the endpoint ----
const C = await core('core-C', alice)
const pX = pkce()
refusal('no token: 401 missing_token', await delegate(undefined, devB, pX.challenge), 401, 'missing_token')
refusal('a garbage token: 401 invalid_token', await delegate('nonsense', devB, pX.challenge), 401, 'invalid_token')
const bobCore = await core('core-bob', bob)
refusal('a target of another user: 403 invalid_target', await delegate(C.tokens.access_token, bobCore.dev, pX.challenge), 403, 'invalid_target')
refusal('an unknown target: 403 invalid_target', await delegate(C.tokens.access_token, 'partnerit_dev_nonexistent', pX.challenge), 403, 'invalid_target')
refusal('the caller as its own target: 403 invalid_target', await delegate(C.tokens.access_token, C.dev, pX.challenge), 403, 'invalid_target')
refusal('bob cannot delegate to alice\'s core B: 403 invalid_target', await delegate(bobCore.tokens.access_token, devB, pX.challenge), 403, 'invalid_target')
refusal('a malformed challenge: 400', await delegate(C.tokens.access_token, devB, 'short'), 400)
refusal('the plain method: 400', await delegate(C.tokens.access_token, devB, pX.challenge, { code_challenge_method: 'plain' }), 400)
const devSpare = await register('core-revoked-target')
const rt = await core('core-rt', alice) // bound, then revoked below
check((await http('POST', `/api/admin/devices/${rt.dev}/revoke`, { jar: adminJar, json: {} })).status === 200, 'the manager revokes a core')
refusal('a revoked target: 403 invalid_target', await delegate(C.tokens.access_token, rt.dev, pX.challenge), 403, 'invalid_target')
check(devSpare !== undefined, 'setup: an unbound core exists')

// a stale ticket: the core has to renew first
const S = await core('core-stale', alice)
await sleep((DELEGATION_AGE + 1) * 1000)
const stale = await delegate(S.tokens.access_token, devSpare, pX.challenge)
refusal('a ticket older than the limit: 401 stale_ticket', stale, 401, 'stale_ticket')
await renew(S)
const afterRenew = await delegate(S.tokens.access_token, devSpare, pX.challenge)
check(afterRenew.status === 200, 'after the core renewed its ticket the delegation is accepted', `${afterRenew.status} ${afterRenew.text.slice(0, 100)}`)

// the limit per delegating core (10 a minute) and the rule per address
const R = await core('core-rate', alice)
const answers = []
for (let i = 0; i < 11; i++) answers.push((await delegate(R.tokens.access_token, devSpare, pkce().challenge)).status)
check(answers.slice(0, 10).every((s) => s === 200) && answers[10] === 429, 'the 11th delegation of one core within a minute: 429', answers.join(','))
const ipAnswers = []
const sameIp = freshIp()
for (let i = 0; i < 11; i++) ipAnswers.push((await delegate('nonsense', devB, pX.challenge, {}, sameIp)).status)
check(ipAnswers.slice(0, 10).every((s) => s === 401) && ipAnswers[10] === 429, 'the plugin\'s rule: the 11th request from one address within a minute: 429', ipAnswers.join(','))

// ---- 3. codes that cannot be redeemed ----
const E = await core('core-E', alice)
const devF = await register('core-F')
const f = await delegateTo(E, devF)
sql(`update verification set expires_at = now() - interval '1 second' where identifier in (select code_hash from device_delegation where to_client_id = '${devF}')`)
const expired = await redeem(devF, f.code, f.verifier)
check(expired.status === 400 && expired.data?.error === 'invalid_grant', 'an expired code: invalid_grant', `${expired.status} ${expired.text.slice(0, 100)}`)
const devG = await register('core-G')
const devH = await register('core-H')
const g = await delegateTo(E, devG)
const crossed = await redeem(devH, g.code, g.verifier)
check(crossed.status === 400 && crossed.data?.error === 'invalid_grant', 'a code for G redeemed as H with G\'s verifier: invalid_grant', `${crossed.status}`)
const noResource = await http('POST', '/api/auth/oauth2/token', { form: { grant_type: 'authorization_code', code: g.code, code_verifier: g.verifier, client_id: devG } })
check(noResource.status === 400 && noResource.data?.error === 'invalid_target', 'no resource on the token request: invalid_target', `${noResource.status}`)

// the issuer is revoked after the code was issued: the open code is withdrawn
const I = await core('core-I', alice)
const devJ = await register('core-J')
const j = await delegateTo(I, devJ)
check(j.res.status === 200, 'setup: I issued a code for J')
check((await http('POST', `/api/admin/devices/${I.dev}/revoke`, { jar: adminJar, json: {} })).status === 200, 'the manager revokes I')
const afterRevoke = await redeem(devJ, j.code, j.verifier)
check(afterRevoke.status === 400 && afterRevoke.data?.error === 'invalid_grant', 'a code issued before its issuer was revoked cannot be redeemed', `${afterRevoke.status} ${afterRevoke.text.slice(0, 100)}`)
check(sql(`select count(*) from device_delegation d join session s on s.id = d.session_id where d.to_client_id = '${devJ}'`) === '0', 'the withdrawn code\'s session is gone as well')
refusal('a revoked caller: 401 device_revoked', await delegate(I.tokens.access_token, devJ, pkce().challenge), 401, 'device_revoked')

// ---- 4. the owner binding of a core is permanent ----
const T = await core('core-T', alice)
await login({ deviceId: T.dev, email: bob.email, secret: bob.secret })
check(sql(`select user_id from device where client_id = '${T.dev}'`) === cA.sub, 'a bound core that another user signs in on keeps its owner')
await renew(bobCore)
refusal('bob cannot delegate to a core bound to alice: 403 invalid_target', await delegate(bobCore.tokens.access_token, T.dev, pkce().challenge), 403, 'invalid_target')
// a target that was unbound when the code was issued and is bound to someone else before the redemption
const devU = await register('core-U')
const E2 = await core('core-E2', alice)
const u = await delegateTo(E2, devU)
await login({ deviceId: devU, email: bob.email, secret: bob.secret })
check(sql(`select user_id from device where client_id = '${devU}'`) === claims(bobCore.tokens.access_token).sub, 'the unbound core was bound to the user who signed in on it')
const rebind = await redeem(devU, u.code, u.verifier)
check(rebind.status === 400 && rebind.data?.error === 'invalid_grant', 'a redemption after the target was bound to another user is refused', `${rebind.status} ${rebind.text.slice(0, 100)}`)
check(sql(`select user_id from device where client_id = '${devU}'`) === claims(bobCore.tokens.access_token).sub, 'the redemption did not rebind the core')

// ---- 5. the window's signature ----
// One core makes at most 10 requests a minute, refused ones included: the refusals are spread over several cores.
const W = await core('core-W', alice)
const W2 = await core('core-W2', alice)
const W3 = await core('core-W3', alice)
const devX = await register('core-X')
const pW = pkce()
const wkRow = sql(`select count(*) from window_key where user_id = '${cA.sub}' and public_key = '${WK.pub}' and first_login_device = '${A.dev}' and revoked_at is null`)
check(wkRow === '1', 'the window key is registered once for the user at the interactive login, with the core it was completed through', wkRow)
check(sql(`select count(*) from window_key where public_key = '${WK.pub}'`) === '2', 'the same key is registered separately for the second user (alice and bob)')
refusal('a delegation without any signature: 401 signature_required', await delegate(W.tokens.access_token, devX, pW.challenge, { sign: false }), 401, 'signature_required')
refusal('a signature without the key: 401 signature_required', await delegate(W.tokens.access_token, devX, pW.challenge, { window_key: undefined }), 401, 'signature_required')
const stranger = windowKeyPair()
refusal('a key that was never registered: 401 unknown_window_key', await delegate(W.tokens.access_token, devX, pW.challenge, { sign: { with_: stranger, as: stranger.pub } }), 401, 'unknown_window_key')
refusal('a malformed key: 401 invalid_window_key', await delegate(W.tokens.access_token, devX, pW.challenge, { sign: { as: 'not-a-key' } }), 401, 'invalid_window_key')
refusal('a registered key sent with a signature of another key: 401 invalid_signature', await delegate(W.tokens.access_token, devX, pW.challenge, { sign: { with_: stranger } }), 401, 'invalid_signature')
refusal('a signature over another target: 401 invalid_signature', await delegate(W.tokens.access_token, devX, pW.challenge, { sign: { over: { target: devSpare } } }), 401, 'invalid_signature')
refusal('a signature over another challenge: 401 invalid_signature', await delegate(W.tokens.access_token, devX, pW.challenge, { sign: { over: { challenge: pkce().challenge } } }), 401, 'invalid_signature')
refusal('a signature made for another calling core: 401 invalid_signature', await delegate(W.tokens.access_token, devX, pW.challenge, { sign: { over: { caller: A.dev } } }), 401, 'invalid_signature')
refusal('a signature over a different time than the one sent: 401 invalid_signature', await delegate(W.tokens.access_token, devX, pW.challenge, { sign: { over: { signedAt: nowSeconds() - 5 } } }), 401, 'invalid_signature')
refusal('an old signed time (two minutes): 401 stale_signature', await delegate(W2.tokens.access_token, devX, pW.challenge, { sign: { signedAt: nowSeconds() - 120 } }), 401, 'stale_signature')
refusal('a signed time in the future (five minutes): 401 stale_signature', await delegate(W2.tokens.access_token, devX, pW.challenge, { sign: { signedAt: nowSeconds() + 300 } }), 401, 'stale_signature')
await renew(bobCore)
refusal('a key registered for another user: 401 unknown_window_key (the key is bound to its user)', await delegate(bobCore.tokens.access_token, devSpare, pW.challenge, { sign: { as: stranger.pub, with_: stranger } }), 401, 'unknown_window_key')
check(sql(`select count(*) from device_delegation where from_client_id = '${W2.dev}'`) === '0', 'no refused request left a delegation record')
const goodW = await delegate(W2.tokens.access_token, devX, pW.challenge)
check(goodW.status === 200 && typeof goodW.data?.code === 'string', 'a signed delegation by the registered key works', `${goodW.status} ${goodW.text.slice(0, 100)}`)
check(sql(`select last_used_at is not null from window_key where user_id = '${cA.sub}' and public_key = '${WK.pub}'`) === 't', 'the key\'s last use is recorded')
const redeemedX = await redeem(devX, goodW.data.code, pW.verifier)
check(redeemedX.status === 200, 'the signed delegation\'s code is redeemed by the target', `${redeemedX.status}`)
// A core cannot register a key: a field on the token request is not read, and a login that carried no key registers none.
const stranger2 = windowKeyPair()
const devY = await register('core-Y')
const pY = pkce()
const codeY = (await delegate(W3.tokens.access_token, devY, pY.challenge)).data?.code
await redeem(devY, codeY, pY.verifier, { window_key: stranger2.pub })
await login({ deviceId: await register('core-Y2'), email: alice.email, secret: alice.secret })
check(sql(`select count(*) from window_key where public_key = '${stranger2.pub}'`) === '0', 'a key named by a core on the token request is not registered')
check(sql(`select count(*) from window_key where user_id = '${cA.sub}'`) === '1', 'a login that carried no window key registers none')
const badAuthorize = await http('GET', `/api/auth/oauth2/authorize?${new URLSearchParams({ response_type: 'code', client_id: await register('core-Y3'), redirect_uri: 'http://127.0.0.1:41000/callback', scope: 'openid offline_access', state: 's', code_challenge: pkce().challenge, code_challenge_method: 'S256', resource: RES, window_key: 'not-a-key' })}`)
check(badAuthorize.status === 400, 'an authorization request with a malformed window key is refused', `${badAuthorize.status}`)
// A second workstation registers its own key.
const second_ws = windowKeyPair()
await login({ deviceId: await register('core-Z'), email: alice.email, secret: alice.secret, windowKey: second_ws.pub })
check(sql(`select count(*) from window_key where user_id = '${cA.sub}' and public_key = '${second_ws.pub}'`) === '1', 'a second workstation\'s key is registered at its own login')

// revocation by the manager
const keysList = await http('GET', `/api/admin/users/${cA.sub}/window-keys`, { jar: adminJar })
const mine = keysList.data?.items?.find((item) => item.fingerprint === WK.pub.slice(0, 12))
check(keysList.status === 200 && keysList.data.items.length === 2 && mine?.firstLoginDevice === A.dev && mine.firstLoginDeviceName === 'core-A' && !!mine.lastUsedAt && mine.revokedAt === null, 'the manager lists a user\'s window keys (first login core and time, last use)', keysList.text.slice(0, 200))
check(!JSON.stringify(keysList.data).includes(WK.pub), 'the list carries a fingerprint, not the whole key')
const rev = await http('POST', `/api/admin/window-keys/${mine?.id}/revoke`, { jar: adminJar, json: {} })
check(rev.status === 200 && rev.data?.revoked === true, 'the manager revokes a window key', `${rev.status}`)
const keysAfter = await http('GET', `/api/admin/users/${cA.sub}/window-keys`, { jar: adminJar })
const revoked = keysAfter.data?.items?.find((item) => item.id === mine?.id)
const other = keysAfter.data?.items?.find((item) => item.id !== mine?.id)
check(!!revoked?.revokedAt && revoked.revokedBy === sql(`select id from "user" where email = '${ADMIN_EMAIL}'`) && typeof revoked.revokedByName === 'string' && revoked.revokedByName.length > 0 && other?.revokedByName === null, 'a revoked key names who revoked it; a usable key has no revoker', JSON.stringify(revoked))
check((await http('POST', '/api/admin/window-keys/nonexistent/revoke', { jar: adminJar, json: {} })).status === 404, 'revoking an unknown key: 404')
await renew(W3)
refusal('a delegation signed by a revoked key: 401 window_key_revoked', await delegate(W3.tokens.access_token, devX, pkce().challenge), 401, 'window_key_revoked')
await login({ deviceId: await register('core-after-revoke'), email: alice.email, secret: alice.secret, windowKey: WK.pub })
check(sql(`select revoked_at is not null from window_key where user_id = '${cA.sub}' and public_key = '${WK.pub}'`) === 't', 'a login with the revoked key does not make it usable again')

// The revocation withdrew alice's open grants. One of the other user stays open for the clean-up that e2e-delegation.sh checks.
await renew(bobCore)
const left = await delegate(bobCore.tokens.access_token, await register('core-left-open'), pkce().challenge)
check(left.status === 200, 'revoking a key of one user leaves the grants of another alone', `${left.status} ${left.text.slice(0, 100)}`)

console.log(fails === 0 ? 'ALL PASSED' : `${fails} FAILED`)
process.exit(fails === 0 ? 0 : 1)
