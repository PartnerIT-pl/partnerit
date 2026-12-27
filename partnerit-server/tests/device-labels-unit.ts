// Unit checks of the labels a device reports at registration (server/lib/device-labels.ts) and of reading `core` out of
// an audit record, and of the short code of a login (server/lib/login-code.ts). Run by tests/e2e.sh as `npx tsx tests/device-labels-unit.ts`; one PASS/FAIL line per assertion.
import { ACCOUNT_MAX, checkLabel, coreOf, HOST_MAX, LabelError } from '../server/lib/device-labels'
import { loginCode } from '../server/lib/login-code'

let fails = 0
const check = (ok: boolean, message: string) => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}`)
  if (!ok) fails++
}
const refusedWith = (field: 'name' | 'host' | 'account', value: string) => {
  try {
    checkLabel(field, value)
    return null
  } catch (error) {
    return error instanceof LabelError ? error.rule : 'other'
  }
}

check(checkLabel('host', undefined) === null && checkLabel('account', null) === null, 'an absent label is null')
check(checkLabel('host', '  jump01.example.invalid ') === 'jump01.example.invalid', 'a host name is trimmed and kept')
check(checkLabel('account', 'DOMAIN\\ops.admin') === 'DOMAIN\\ops.admin' && checkLabel('account', "o'brien") === "o'brien", 'an account with a backslash or an apostrophe is kept')
check(refusedWith('host', 'a'.repeat(HOST_MAX + 1)) === 'too_long' && checkLabel('host', 'abcdefghij.'.repeat(23).slice(0, HOST_MAX)) !== null, 'a host over the DNS limit is refused, one at the limit is kept')
check(refusedWith('account', 'a'.repeat(ACCOUNT_MAX + 1)) === 'too_long', 'an account over the limit is refused')
check(checkLabel('name', 'jump01 (ops)') === 'jump01 (ops)' && refusedWith('name', 'a b '.repeat(21)) === 'too_long' && refusedWith('name', 'core'+String.fromCharCode(0x202e)) === 'control_character', 'a device name follows the same rules, up to 80 characters')
check(refusedWith('host', '   ') === 'empty', 'a blank label is refused')
check(refusedWith('host', 'jump\nhost') === 'control_character' && refusedWith('account', 'ops\u0000') === 'control_character' && refusedWith('account', 'ops'+String.fromCharCode(0x202e)+'evil') === 'control_character', 'control, NUL and bidirectional override characters are refused')
check(['<b>x</b>', 'a&b', 'a"b', 'a`b'].every((v) => refusedWith('account', v) === 'markup_character'), 'markup characters are refused')
for (const [value, what] of [
  ['-----BEGIN OPENSSH PRIVATE KEY-----', 'a private key header'],
  ['ssh://ops:hunter2@host', 'credentials in a URL'],
  ['ops password=hunter2', 'a password assignment'],
  ['token: abcdef', 'a token assignment'],
  ['ghp_abcdefghijklmnopqrstuvwxyz0123', 'a token prefix'],
  ['0123456789abcdef0123456789abcdef01234567', 'a long hex run'],
  ['Bearer abcdefghijklmnopqrstuvwxyz', 'a bearer value'],
] as const) check(refusedWith('account', value) === 'secret_like', `${what} is refused as secret-like`)
check(checkLabel('host', 'build-server-01.corp.example.invalid') !== null, 'an ordinary long host name is not secret-like')

const record = (data: unknown) => ({ v: 1, data })
check(JSON.stringify(coreOf(record({ context: { core: { instance: 'i1', host: 'h', account: 'a', extra: 'x' } } }))) === '{"instance":"i1","host":"h","account":"a"}', 'core is read from data.context.core, other keys dropped')
check(coreOf(record({ core: { instance: 'i2' } }))?.instance === 'i2' && coreOf(record({ core: { instance: 'i2' } }))?.host === null, 'core is read from data.core, missing parts are null')
check(coreOf(record({})) === null && coreOf(record({ context: { core: 'x' } })) === null && coreOf(null) === null && coreOf({}) === null, 'a record without a core gives null')
check(coreOf(record({ core: { instance: 5, host: 'h'.repeat(400) } }))?.instance === null && coreOf(record({ core: { host: 'h'.repeat(400) } }))?.host?.length === HOST_MAX, 'non-text parts are null and long ones are clipped')

// The login code: the value the window computes too (computed independently for this vector). In a function: the file has no top-level await.
async function loginCodes() {
  const request = { response_type: 'code', client_id: 'client-1', redirect_uri: 'http://127.0.0.1:49152/callback', state: 'state-1', code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM' }
  const codeOf = (changed: Record<string, string> = {}) => loginCode(new URLSearchParams({ ...request, ...changed }).toString())
  const code = await codeOf()
  check(code === 'HD6M-EW82', 'the code of a request is the specified one')
  check((await codeOf({ sig: 'x', exp: '1' })) === code, 'what the server adds to the signed query does not change it')
  const others = await Promise.all([{ client_id: 'client-2' }, { code_challenge: 'other' }, { state: 'state-2' }, { redirect_uri: 'http://127.0.0.1:49153/callback' }].map((changed) => codeOf(changed as Record<string, string>)))
  check(others.every((other) => other !== null && other !== code), 'another client, challenge, state or redirect address gives another code')
  check((await codeOf({ code_challenge: '' })) === null && (await loginCode('')) === null, 'a request without a challenge has no code')
  check((await codeOf({ state: 'state-1\nhttp' })) === null, 'a value with a line break has no code, because the values are joined with one')
}

void loginCodes().then(() => process.exit(fails ? 1 : 0))
