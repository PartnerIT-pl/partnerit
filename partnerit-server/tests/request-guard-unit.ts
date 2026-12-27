// Unit check of the request guard (server/lib/request-guard.ts): a request body that names `oauth_query` in any spelling is
// recognised, so the browser session cookie is not honoured for it; a token request with a repeated or empty field is refused. No server or database. Run as
// `npx tsx tests/request-guard-unit.ts`; one PASS/FAIL line per assertion.
import { carriesOauthQuery, forwardedCookies, tokenFormProblem } from '../server/lib/request-guard'

let fails = 0
const check = (ok: boolean, message: string) => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}`)
  if (!ok) fails++
}
const named: Array<[string, string]> = [
  ['plain JSON', '{"email":"a@example.invalid","oauth_query":"x=1"}'],
  ['JSON with a \\u escape', '{"email":"a@example.invalid","oauth\\u005fquery":"x=1"}'],
  ['JSON with a capital \\U-style hex escape', '{"oauth\\u005Fquery":"x=1"}'],
  ['JSON with the whole key escaped', '{"\\u006fauth_query":"x=1"}'],
  ['JSON nested in a list', '[{"oauth\\u005fquery":"x"}]'],
  ['plain form', 'email=a%40example.invalid&oauth_query=x%3D1'],
  ['form with an encoded underscore', 'oauth%5Fquery=x'],
  ['form with an encoded letter', 'oau%74h_query=x'],
  ['form with the whole key encoded', '%6fauth%5fquery=x'],
  ['form encoded twice', 'oauth%255Fquery=x'],
  ['form with a plus in front', '+oauth_query=x'],
]
for (const [name, body] of named) check(carriesOauthQuery(body), `${name} is recognised`)
for (const [name, body] of [['an empty body', ''], ['an unrelated JSON', '{"email":"a@example.invalid","password":"fake"}'], ['an unrelated form', 'email=a%40example.invalid&other=1']] as const) {
  check(!carriesOauthQuery(body), `${name} is not taken for it`)
}
check(forwardedCookies('better-auth.session_token=a; x=1', { authorizationLogin: carriesOauthQuery('oauth%5Fquery=x') }) === 'x=1', 'the session cookie is dropped for a request with an encoded key')

const login = 'grant_type=authorization_code&client_id=dev-1&code=x&code_verifier=y&resource=r'
const renewal = 'grant_type=refresh_token&client_id=dev-1&refresh_token=x&resource=r'
for (const good of [login, renewal, `${login}&resource=r2`]) check(tokenFormProblem(good) === undefined, `an ordinary token request passes (${good})`)
for (const bad of [
  ...['client_id=', 'client_id=dev-2', '%63lient_id=', 'grant_type=x', 'code=', 'code_verifier=z', 'device_key=a&device_key=b'].map((more) => `${login}&${more}`),
  `${renewal}&refresh_token=`, `\uFEFF${login}`, login.replace('dev-1', ''), login.replace('client_id=dev-1&', ''), login.replace('code=x', 'code='), renewal.replace('refresh_token=x', 'refresh_token='),
  login.replace('authorization_code', 'authorization_code%20'), login.replace('authorization_code', '+authorization_code'),
]) check(tokenFormProblem(bad) !== undefined, `a token request that could be read in two ways is refused (${JSON.stringify(bad)})`)
process.exit(fails ? 1 : 0)
