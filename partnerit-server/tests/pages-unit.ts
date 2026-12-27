// Unit checks of the server's pages: text of other people is shown with its invisible characters as codes and its direction kept to
// itself (JsonBlock, the values of facts, the name of a tool), a sign-out the server did not confirm keeps the visitor where they
// are, the sign-in page names the device of the very query it sends, a value of an unexpected shape is shown whole, and the
// texts of incidents that were not checked, or stand for several secrets, say so; a step of the sign-in or the set-up that the
// server did not answer can be repeated, also when the server had done it. No server and no browser. Run as
// `npx tsx tests/pages-unit.ts`.
import { ref } from 'vue'
import { isClearedAccess } from '../app/utils/fact-text'
import { messages, provide, render, setupOf, textOf } from './lib/pages'

let fails = 0
const check = (ok: boolean, message: string, detail: unknown = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${String(detail).slice(0, 500)})` : ''}`)
  if (!ok) fails++
}
const RLO = '\u202E'
const ZERO = '\u200B'
const HIDDEN = /[\u202A-\u202E\u2066-\u2069\u200B-\u200F]/

// ---- a record as JSON ----
{
  const plain = { command: 'ls -l "a b"\nid', list: [1, true, null], nested: { a: '<b>' } }
  check(textOf(await render('JsonBlock', { value: plain, label: 'x' })) === JSON.stringify(plain, null, 2), 'a record of plain characters is its indented JSON, line by line')
  const html = await render('JsonBlock', { value: { command: `echo ${RLO}drowssap${ZERO}` }, label: 'x' })
  check(!HIDDEN.test(html) && html.includes('<span class="unseen">U+202E</span>') && html.includes('<span class="unseen">U+200B</span>'), 'a direction mark and a zero-width character in a record stand as their codes', html)
  const mixed = await render('JsonBlock', { value: { 'אב': 'גד' }, label: 'x' })
  check(/<pre[^>]* dir="ltr"/.test(mixed) && mixed.includes('<bdi dir="ltr">&quot;אב&quot;</bdi>: <bdi dir="ltr">&quot;גד&quot;</bdi>'), 'a key and a value in a script written from right to left are isolated from each other', mixed)
}

// ---- signing out ----
{
  const location = { href: 'https://server.example.test/incidents' }
  const state: Record<string, any> = {}
  let answer: (init?: any) => Promise<unknown> = async () => ({ ok: true, status: 200 })
  provide({ useState: (key: string, init: () => unknown) => (state[key] ??= ref(init())), useRouter: () => ({ replace: async () => {} }), window: { location } })
  const { useSession } = await import('../app/composables/useSession')
  const real = globalThis.fetch
  globalThis.fetch = ((_: string, init: any) => answer(init)) as never
  const attempt = async (given: (init?: any) => Promise<unknown>) => {
    answer = given
    const session = useSession()
    session.me.value = { id: 'u', name: 'N', email: 'n@example.invalid', roles: [] } as never
    session.state.value = 'signed-in'
    location.href = 'https://server.example.test/incidents'
    const done = await session.signOut()
    return { done, at: location.href, state: session.state.value, me: session.me.value !== null }
  }
  for (const [name, given] of [['an answer 500', async () => ({ ok: false, status: 500 })], ['an answer 403', async () => ({ ok: false, status: 403 })], ['no answer', async () => { throw new TypeError('fetch failed') }]] as const) {
    const r = await attempt(given)
    check(r.done === false && r.at.endsWith('/incidents') && r.state === 'signed-in' && r.me, `a sign-out with ${name} leaves the visitor signed in on their page and says so`, JSON.stringify(r))
  }
  {
    // A connection that hangs: the request ends only through its signal, whose time is made short here.
    const timeout = AbortSignal.timeout
    let asked = 0
    AbortSignal.timeout = (ms) => { asked = ms; return timeout.call(AbortSignal, 5) }
    const hangs = (init: any) => new Promise((_, reject) => init.signal?.addEventListener('abort', () => reject(init.signal.reason)))
    const r = await Promise.race([attempt(hangs), new Promise<null>((resolve) => setTimeout(() => resolve(null), 500))])
    check(r?.done === false && r.state === 'signed-in' && asked > 0 && asked <= 15_000, 'a sign-out that is never answered ends after some seconds, as a failed one', JSON.stringify(r))
    AbortSignal.timeout = timeout
  }
  for (const [name, status] of [['accepted', 200], ['of a session that is gone (401)', 401]] as const) {
    const r = await attempt(async () => ({ ok: status === 200, status }))
    check(r.done === true && r.at === '/login' && !r.me, `a sign-out ${name} leads to the sign-in page`, JSON.stringify(r))
  }
  globalThis.fetch = real
}

// ---- the sign-in page: one reading of the query ----
{
  const QUERY = 'client_id=partnerit_dev_1&state=a?b=c&sig=x%2By'
  const asked: string[] = []
  const sent: Array<Record<string, unknown>> = []
  let waits: number | undefined
  let again = async (_data: any, _error: any) => {}
  const DEVICE = { name: 'WS-01', registeredAt: '2026-12-01T10:00:00.000Z', enrolled: true }
  const open = (fullPath: string, device: unknown, status = 400) => {
    asked.length = sent.length = 0
    provide({
      definePageMeta: () => {}, useHead: () => {}, onMounted: () => {}, useRoute: () => ({ fullPath }), statusOf: (e: any) => e?.statusCode ?? 0,
      window: { location: { search: `?${fullPath.split('#')[0]!.split('?').slice(1).join('?')}`, href: '' } },
      useFetch: async (_: string, o: any) => { asked.push(o.query.oauth_query); waits = o.timeout; const [data, error] = [ref(device), ref(device ? null : { statusCode: status })]; return { data, error, refresh: () => again(data, error) } },
      useI18n: () => ({ t: (key: string) => key }),
    })
  }
  const real = globalThis.fetch
  globalThis.fetch = (async (_: string, init: any) => { sent.push(JSON.parse(init.body)); return { ok: true, status: 200, json: async () => ({ twoFactorRedirect: true }) } }) as never
  open(`/login?${QUERY}#part`, DEVICE)
  let page = await setupOf('pages/login.vue')
  await page.submitPassword()
  check(asked[0] === QUERY && sent[0]?.oauth_query === QUERY, 'the device is asked about, and the form sent, with the same whole query', JSON.stringify([asked, sent]))
  open(`/login?${QUERY}`, null)
  page = await setupOf('pages/login.vue')
  await page.submitPassword()
  await page.submitCode()
  check(sent.length === 0, 'a query that names no device is never sent with a password or a code', JSON.stringify(sent))
  open('/login', null)
  page = await setupOf('pages/login.vue')
  await page.submitPassword()
  check(asked.length === 0 && sent.length === 1 && !('oauth_query' in sent[0]!), 'without a query the page signs in to the pages of the server', JSON.stringify(sent))
  globalThis.fetch = real
  const { login, state } = messages.en
  open(`/login?${QUERY}`, null)
  let html = await render('pages/login.vue')
  check(html.includes(login.linkTitle) && !html.includes('<form'), 'a link the server refused is explained and has no form', html)
  open(`/login?${QUERY}`, null, 503)
  html = await render('pages/login.vue')
  check(html.includes(state.error.title) && html.includes(login.askFailed) && html.includes('<button') && !html.includes('<form'), 'when the server did not say which device asks, the page offers to try again and has no form', html)
  check(/<section[^>]*data-blocked="server".*<div[^>]*role="alert"[^>]*><\/div>.*<\/section>/s.test(html), 'the place for a second failure is in the page before there is one', html)
  {
    open(`/login?${QUERY}`, null, 503)
    page = await setupOf('pages/login.vue')
    const failed = 'login.askFailedAgain'
    await page.askAgain()
    check(page.error.value === failed && !page.busy.value && waits! > 0, 'a second failure is said, and the wait for an answer has an end', JSON.stringify([page.error.value, waits]))
    let during = ''
    again = async () => { during = `${page.busy.value}/${page.error.value}` }
    await page.askAgain()
    check(during === 'true/' && page.error.value === failed, 'the message goes while the page asks and comes back, so a third failure is said again', during)
    again = async (data, error) => { data.value = DEVICE; error.value = null }
    await page.askAgain()
    check(page.error.value === '' && page.blocked.value === null, 'an answer brings the form without the old message', page.error.value)
    again = async () => {}
  }
  open(`/login?${QUERY}`, DEVICE)
  html = await render('pages/login.vue')
  check(html.includes('WS-01') && html.includes('<form') && !html.includes('data-blocked'), 'a named device is shown above the form', html)
  check(!html.includes('data-request-code') && !html.includes(login.requestCodeHint), 'a request without a code says nothing about one', html)
  open(`/login?${QUERY}`, { ...DEVICE, code: 'FAKE-CODE' })
  html = await render('pages/login.vue')
  check(/<code[^>]*data-request-code[^>]*>FAKE-CODE<\/code>/.test(html) && html.includes(login.requestCodeHint), 'the code of a request is shown, with what to compare it with', html)
}

// ---- the sign-in and the set-up: a server that does not answer ----
{
  const real = globalThis.fetch
  const timeout = AbortSignal.timeout
  let waits = 0
  AbortSignal.timeout = (ms) => { waits = ms; return timeout.call(AbortSignal, 5) }
  type Answer = 'hangs' | 'body hangs' | { status?: number; body?: Record<string, unknown> }
  let asked: string[] = []
  let answers: Array<[string, Answer]> = []
  const until = (signal?: AbortSignal) => new Promise<never>((_, reject) => signal?.addEventListener('abort', () => reject(signal.reason)))
  globalThis.fetch = (async (path: string, init: any) => {
    asked.push(path.split('/').pop()!)
    const at = answers.findIndex(([name]) => path.endsWith(name))
    if (at < 0) return { ok: true, status: 200, headers: new Headers(), json: async () => ({}) }
    const [, answer] = answers.splice(at, 1)[0]!
    if (answer === 'hangs') return until(init.signal)
    if (answer === 'body hangs') return { ok: true, status: 200, headers: new Headers(), json: () => until(init.signal) }
    return { ok: (answer.status ?? 200) < 400, status: answer.status ?? 200, headers: new Headers(), json: async () => answer.body ?? {} }
  }) as never
  const within = <T>(work: Promise<T>) => Promise.race([work, new Promise<'still busy'>((resolve) => setTimeout(() => resolve('still busy'), 500))])
  const refused = (code: string): Answer => ({ status: 401, body: { code } })
  const location = { href: '' }
  const QUERY = 'client_id=partnerit_dev_1&sig=x'
  const page = async (file: string, fullPath: string, query: Record<string, string> = {}) => {
    asked = []
    location.href = ''
    provide({
      definePageMeta: () => {}, useHead: () => {}, onMounted: () => {}, useRoute: () => ({ fullPath, query }), window: { location },
      useFetch: async () => ({ data: ref({ name: 'WS-01', registeredAt: '2026-12-01T10:00:00.000Z', enrolled: true }), error: ref(null), refresh: async () => {} }),
      useI18n: () => ({ t: (key: string) => key }),
    })
    return setupOf(file)
  }
  for (const hang of ['hangs', 'body hangs'] as const) {
    const login = await page('pages/login.vue', '/login')
    answers = [['/email', hang]]
    let end = await within(login.submitPassword())
    check(end !== 'still busy' && !login.busy.value && login.error.value === 'login.noAnswer' && login.stage.value === 'password' && location.href === '' && waits > 0 && waits <= 20_000, `a password that is not answered (${hang}) ends with a message and a free button`, JSON.stringify([end, login.error.value, location.href, waits]))
    answers = [['/email', { body: { twoFactorRedirect: true } }], ['/verify-totp', hang], ['/verify-totp', refused('INVALID_TWO_FACTOR_COOKIE')]]
    await login.submitPassword()
    end = await within(login.submitCode())
    check(end !== 'still busy' && !login.busy.value && login.error.value === 'login.noAnswer' && !login.expired.value && location.href === '', `so does a code (${hang})`, JSON.stringify([end, login.error.value, location.href]))
    await login.submitCode()
    check(login.expired.value && login.error.value === 'login.stepExpired', 'a code the server had accepted after all leads back to the password', login.error.value)
  }
  {
    const login = await page('pages/login.vue', `/login?${QUERY}`)
    answers = [['/email', { body: { twoFactorRedirect: true } }], ['/verify-totp', 'hangs'], ['/verify-totp', { body: { token: 'fake' } }]]
    await login.submitPassword()
    await within(login.submitCode())
    await login.submitCode()
    check(login.expired.value && location.href === '', 'for a waiting application a session without the way back starts again, and does not end at the pages of the server', location.href)
  }
  const URI = { body: { totpURI: 'otpauth://totp/x?secret=ABCD' } }
  const invited = async () => {
    const setup = await page('pages/setup.vue', '/setup', { token: 'fake', email: 'a@example.invalid' })
    setup.password.value = setup.repeat.value = 'fake-password-1'
    return setup
  }
  {
    const setup = await invited()
    answers = [['/reset-password', 'hangs']]
    const end = await within(setup.setPassword())
    check(end !== 'still busy' && !setup.busy.value && setup.error.value === 'login.noAnswer' && setup.stage.value === 'password', 'a new password that is not answered ends with a message and a free button', JSON.stringify([end, setup.error.value]))
    answers = [['/reset-password', refused('INVALID_TOKEN')], ['/enable', URI]]
    await setup.setPassword()
    check(setup.stage.value === 'verify' && !setup.linkDead.value && setup.error.value === '', 'when the server had set it, the next attempt goes on with the second factor', JSON.stringify([setup.stage.value, setup.error.value]))
  }
  {
    const setup = await invited()
    answers = [['/reset-password', 'hangs']]
    await within(setup.setPassword())
    answers = [['/reset-password', refused('INVALID_TOKEN')], ['/email', refused('INVALID_EMAIL_OR_PASSWORD')]]
    await setup.setPassword()
    check(setup.stage.value === 'enrol' && !setup.linkDead.value && setup.error.value === 'setup.linkUsed', 'with another password than the one that was set, the page says so and asks for that one', JSON.stringify([setup.stage.value, setup.error.value]))
    const first = await invited()
    answers = [['/reset-password', refused('INVALID_TOKEN')]]
    await first.setPassword()
    check(first.linkDead.value && first.toSignIn.value && first.error.value === 'setup.invalidLink' && asked.length === 1, 'an invitation refused at the first attempt is still a dead link', JSON.stringify([first.error.value, asked]))
  }
  {
    // The page loaded again after the password was set: the address no longer holds the used link.
    const setup = await invited()
    let address = ''
    Object.assign((globalThis as any).window, { history: { state: null, replaceState: (_: unknown, __: string, to: string) => { address = to } } })
    answers = [['/enable', URI]]
    await setup.setPassword()
    check(address === '/setup?email=a%40example.invalid', 'once the password is set, the address of the page holds no used link, so loading it again goes on with the second factor', address)
    const again = await page('pages/setup.vue', '/setup', { email: 'a@example.invalid' })
    check(again.stage.value === 'enrol' && again.email.value === 'a@example.invalid', 'and that page asks for the password that is set', again.stage.value)
    answers = [['/email', { body: { twoFactorRedirect: true } }], ['/enable', refused('INVALID_TWO_FACTOR_COOKIE')]]
    await again.enrol()
    check(again.error.value === 'setup.already' && again.toSignIn.value, 'an account that is ready is led to the sign-in', JSON.stringify([again.error.value, again.toSignIn.value]))
  }
  {
    const setup = await invited()
    answers = [['/enable', 'hangs']]
    await within(setup.setPassword())
    check(setup.stage.value === 'enrol' && setup.error.value === 'login.noAnswer', 'after the password is set, an unanswered step does not send the used invitation again', setup.stage.value)
    answers = [['/enable', URI]]
    await setup.enrol()
    setup.code.value = '123456'
    answers = [['/verify-totp', 'hangs']]
    await within(setup.verify())
    check(setup.stage.value === 'verify' && !setup.busy.value && setup.error.value === 'login.noAnswer', 'an unanswered code of the set-up ends with a message and a free button', setup.error.value)
    answers = [['/verify-totp', refused('INVALID_TWO_FACTOR_COOKIE')], ['/email', { body: { twoFactorRedirect: true } }], ['/sign-out', 'hangs']]
    await within(setup.verify())
    check(setup.stage.value === 'verify' && setup.error.value === 'setup.signOutFailed', 'a sign-out that is not answered is said', setup.error.value)
    asked = []
    await setup.verify()
    check(setup.stage.value === 'done' && asked.join() === 'sign-out', 'an account whose code the server had accepted is ready, and the code is not sent again', JSON.stringify([setup.stage.value, asked]))
  }
  AbortSignal.timeout = timeout
  globalThis.fetch = real
}

// ---- a change of the administration whose outcome is not known ----
{
  const { useAction } = await import('../app/composables/useAction')
  const said: string[] = []
  provide({ useSession: () => ({ expired: () => {} }), useAnnounce: () => ({ announce: () => {}, alert: (text: string) => said.push(text) }), useI18n: () => ({ t: (key: string) => key }), statusOf: (e: any) => e?.statusCode ?? 0 })
  const failed = async (error: unknown) => {
    provide({ $fetch: async () => { throw error } })
    const action = useAction()
    await action.send('POST', '/api/admin/users', {})
    return action.failure.value
  }
  const [hung, error, refused] = [await failed(new DOMException('timed out', 'TimeoutError')), await failed({ statusCode: 500 }), await failed({ statusCode: 403 })]
  check(hung?.kind === 'unanswered' && error?.kind === 'failed' && refused?.kind === 'refused' && said.join() === 'action.unanswered,action.failed,action.refused', 'a change that was not answered is told apart from one the server reported an error for, and from a refused one', JSON.stringify([hung, error, refused, said]))
  for (const locale of ['en', 'pl'] as const) {
    const { action } = messages[locale]
    const notice = async (failure: unknown) => textOf(await render('ActionFailure', { failure, hint: 'HINT' }, locale))
    const [open, sure] = [await notice(hung), await notice(refused)]
    check(open.includes(action.unanswered) && open.includes('HINT') && open.includes(action.check) && (await notice(error)).includes(action.check), `the notice of such a change says that it may have been made, and offers to read the current state (${locale})`, open)
    check(sure === action.refused, `the one of a refused change does not (${locale})`, sure)
  }
}

// ---- incidents: the tool's name ----
const row = (more: Record<string, unknown>) => ({
  incident_id: 'i', state: 'open', route: 'tool_result', rule: 'text.secret.token', secret_type: 'token', origin: { kind: 'tool_call', tool: null }, reached: null, occurrences: 1, format: null, subject: null, ...more,
})
provide({ useRoute: () => ({ params: { device: 'd', id: 'i' }, query: {}, path: '/incidents/d/i' }), useLabel: () => (_: string, value: string) => value, useSession: () => ({ me: ref(null) }), useCopy: () => ({ copied: ref(false), copy: () => {} }), useDirectory: () => ({ systemWords: () => null, hostName: () => null, targetKind: () => null }) })
const detail = (incident: unknown, locale: 'en' | 'pl' = 'en') => {
  provide({ useApi: () => ({ data: ref({ incident, history: [] }), state: ref('ready'), reload: () => {} }) })
  return render('pages/incidents/[device]/[id].vue', {}, locale)
}
{
  const tool = `Ba${RLO}hs`
  for (const [name, incident] of [['of the agent', row({ agent_tool: tool })], ['of the application', row({ origin: { kind: 'tool_call', tool } })]] as const) {
    const all = [await render('IncidentSubject', { incident }), await render('IncidentSubject', { incident, brief: true }), await detail(incident)]
    check(all.every((html) => !HIDDEN.test(html) && html.includes('U+202E')), `the name of a tool ${name} shows a direction mark as its code in the sentence, the list and the record`, all.find((html) => HIDDEN.test(html)))
  }
  const said = textOf(await render('IncidentSubject', { incident: row({ agent_tool: 'Bash', subject: { kind: 'command', text: 'id' } }) }, 'pl'))
  check(said === 'Narzędzie Bash wykonało polecenie id', 'the sentence about a tool reads as before', said)
  // In a row of the list a short word of the command (an option) is one piece, and the command reads as it was given.
  const command = `docker login  -u deploy --password-stdin https://registry.example.test/a/very/long/path ${RLO}x`
  const brief = await render('IncidentSubject', { incident: row({ agent_tool: 'Bash', subject: { kind: 'command', text: command } }), brief: true })
  const words = [...brief.matchAll(/<span class="word">(.*?)<\/span>/g)].map((m) => m[1])
  check(words.includes('-u') && words.includes('--password-stdin') && !words.some((word) => word!.includes('registry')) && brief.replace(/<[^>]*>/g, '').includes(command.replace(RLO, 'U+202E')), 'a row keeps the short words of a command whole and changes nothing in it', brief)
  // A system whose name the server does not know: its identifier is not left to be read as a name.
  const nameless = textOf(await render('SystemRef', { id: '33333333-3333-4333-8333-333333333333', name: null, withId: false }))
  check(nameless.startsWith('name not known') && nameless.includes('33333333-3333-4333-8333-333333333333'), 'a system without a known name says so beside its identifier', nameless)
  // A page that was given no name asked only the directory, which holds a part of the systems and may still load.
  const unasked = textOf(await render('SystemRef', { id: '33333333-3333-4333-8333-333333333333' }))
  check(!unasked.includes('not known') && unasked.includes('33333333-3333-4333-8333-333333333333'), 'a system whose name nobody asked for shows its identifier and claims nothing', unasked)
}

// ---- incidents: the person, the session and the conversation ----
{
  const said = Object.fromEntries(['user', 'session', 'conversation', 'decided_by'].map((name) => [name, `${name}${RLO}x${ZERO}`]))
  const incident = row({ ...said, state: 'confirmed', device: { id: 'd', name: 'D' } })
  const list = { apiQuery: ref({}), values: ref({}), cleared: ref(null), active: ref([]) }
  const none = { template: '', render: () => null }
  provide({ useListQuery: () => list, useDevices: () => ref([]), useWorkspaces: () => ({ any: ref(false), options: ref([]), path: () => null }) })
  provide({ useApi: () => ({ data: ref({ incident, history: [{ number: 1, kind: 'incident_state', state: 'confirmed', by: said.decided_by }], items: [incident], total: 1, page: 1, limit: 50 }), state: ref('ready'), detail: ref(''), busy: ref(false), reload: () => {} }) })
  for (const [name, file, fields] of [['list', 'pages/incidents/index.vue', ['user']], ['record', 'pages/incidents/[device]/[id].vue', Object.keys(said)]] as const) {
    const html = await render(file, {}, 'en', { FilterForm: none, SortHeader: none, ListPagination: none })
    const text = textOf(html)
    // An address keeps the value itself, percent-encoded; the text shows the codes.
    check(!HIDDEN.test(html) && fields.every((field) => text.includes(`${field}U+202ExU+200B`)), `the incident ${name} shows the hidden characters of ${fields.join(', ')} as codes`, html)
    if (name === 'record') check(text.split('decided_byU+202Ex').length === 3, 'also of who decided, in the history', text)
  }
}

// ---- the audit: what the application and the agent named ----
{
  const said = Object.fromEntries(['user', 'server', 'session', 'conversation'].map((name) => [name, `${name}${RLO}x`]))
  const record = { ...said, number: 1, seq: null, tool: `read${RLO}elif_`, device: { id: 'd', name: 'D' }, system: null, host: null }
  const list = { apiQuery: ref({}), values: ref({}), cleared: ref(null), active: ref([]) }
  const stub = { template: '', render: () => null }
  provide({ useListQuery: () => list, useDevices: () => ref([]), useDirectory: () => ({ systemOptions: ref([]), targetKind: () => null }), useRoute: () => ({ params: { device: 'd', number: '1' }, query: {}, path: '/audit' }) })
  provide({ useApi: () => ({ data: ref({ record, payload: null, chain_break: null, items: [record], total: 1, page: 1, limit: 50 }), state: ref('ready'), detail: ref(''), busy: ref(false), reload: () => {} }) })
  for (const [name, file] of [['list', 'pages/audit/index.vue'], ['record', 'pages/audit/[device]/[number].vue']] as const) {
    const html = await render(file, {}, 'en', { FilterForm: stub, SortHeader: stub, ListPagination: stub })
    check(!HIDDEN.test(html) && textOf(html).includes('readU+202Eelif_'), `the name of a tool in the audit ${name} shows a direction mark as its code`, html)
    const names = name === 'list' ? ['user', 'server'] : Object.keys(said)
    check(names.every((field) => textOf(html).includes(`${field}U+202Ex`)), `so do ${names.join(', ')}`, html)
  }
}

// ---- the values of facts ----
{
  const ODD = { a: `x${RLO}`, b: [1, { c: 2 }] }
  const fact = (value: unknown) => ({ key: 'k', value, source: 'collected' })
  for (const as of [undefined, 'manager', 'driver'] as const) {
    for (const value of [ODD, ['a', { b: 1 }], [1, 2]]) {
      const html = await render('ContentValue', { fact: fact(value), as })
      check(textOf(html).includes(JSON.stringify(value).replace(RLO, 'U+202E')) && html.includes(messages.en.knowledge.valueOdd), `a value of the shape ${Array.isArray(value) ? 'list' : 'object'} as ${as ?? 'a value'} is shown whole, with a note`, html)
    }
  }
  const shown = async (value: unknown, as?: string) => textOf(await render('ContentValue', { fact: fact(value), as }))
  check((await shown('argocd:shop', 'manager')) === 'Argo CD: shop' && (await shown('ebs.csi.aws.com, default', 'driver')) === 'ebs.csi.aws.com' && (await shown(false)) === 'No' && (await shown(['a', 'b'])) === 'ab' && (await shown('a\nb')) === 'a\nb' && (await shown(7)) === '7', 'the usual values read as before')
  check(!HIDDEN.test(await render('FactValue', { value: `a${RLO}b` })) && !HIDDEN.test(await render('FactValue', { value: [`a${RLO}b`] })) && !HIDDEN.test(await render('ContentValue', { fact: fact(`helm:a${RLO}b`), as: 'manager' })), 'a direction mark in the text of a fact stands as its code')
  // A field of a way in that a person emptied is an empty text; the same text elsewhere is no value.
  const entry = { sources: [{ fact_id: 'f1', field: 'account', value: '', kind: 'person', author: null, date: '2026-12-27T09:00:00Z', gone_at: null, basis: '' }] }
  check(textOf(await render('AccessSources', { entry })).includes(messages.en.knowledge.valueCleared), 'a field of a way in that a person emptied says so')
  check(isClearedAccess('access.ssh[main].account', '') && !isClearedAccess('access.ssh[main].account', 'root') && !isClearedAccess('app.note', ''), 'and only such a field counts as emptied')
}

// ---- what an agent wrote beside a value ----
{
  const text = `from${RLO}x${ZERO}`
  const agent = { basis: text, author: 'claude:1', channel: 'ssh', session: text, recorded_at: null, device: null, uploaded_by: null }
  const note = { note_id: 'n', kind: null, text, basis: text, refs: [text], author: text, created_at: null }
  const source = { fact_id: 'f', field: 'user', value: 'x', kind: 'agent', author: text, basis: text, date: null }
  for (const [name, props, times] of [['AgentSource', { agent }, 2], ['NotesList', { notes: [note], empty: '' }, 4], ['AccessSources', { entry: { sources: [source], binding: null } }, 2]] as const) {
    const html = await render(name, props)
    check(!HIDDEN.test(html) && html.split('U+202E').length === times + 1, `${name} shows the hidden characters of what an agent wrote as their codes`, html)
  }
}

// ---- identifiers and kinds are said in words ----
for (const locale of ['en', 'pl'] as const) {
  const { incidents, knowledge, secretType } = messages[locale]
  const words = (group: string, value: string) => (messages[locale] as any)[group]?.[value] ?? value
  const t = (key: string) => key.split('.').reduce((at: any, part) => at[part], messages[locale]) as string
  const { incidentWords } = globalThis as any
  check(incidentWords(row({ secret_type: 'token' }), t, words) === secretType.token && incidentWords(row({ secret_type: 'unchecked' }), t, words) === incidents.nameUnchecked && incidentWords(row({ state: 'rejected' }), t, words) === incidents.nameRefused && incidentWords(row({ secret_type: null }), t, words) === incidents.nameOther, `an incident is called by what was found (${locale})`)
  const agent = (author: string) => ({ basis: 'b', author, channel: 'ssh', session: null, recorded_at: null, device: null, uploaded_by: { id: 'u1', name: 'Ann' } })
  const of = async (author: string) => textOf(await render('AgentSource', { agent: agent(author) }, locale))
  const [person, relayed, codex] = [await of('user:u1'), await of('relayed-by:u1'), await of('codex:conversation-1')]
  check(!person.includes('u1') && person.includes(knowledge.recordedBy.person) && person.split('Ann').length === 3, `a fact a person entered names the person, not the account's identifier (${locale})`, person)
  check(!relayed.includes('u1') && relayed.includes(knowledge.recordedBy.relayed) && relayed.includes(knowledge.author.relayed), `a fact passed on for somebody else says that its author is not confirmed (${locale})`, relayed)
  check(codex.includes('Codex CLI') && codex.includes('conversation-1') && codex.includes(knowledge.recordedBy.agent), `an agent is named by its program (${locale})`, codex)
  const note = textOf(await render('NotesList', { notes: [{ note_id: 'n', kind: null, text: 'x', basis: null, refs: [], author: 'user:u1', created_at: null }], empty: '' }, locale))
  const source = { fact_id: 'f', field: 'port', value: 1, kind: 'agent', author: 'relayed-by:u1', basis: null, date: null, gone_at: null }
  const sources = textOf(await render('AccessSources', { entry: { sources: [source], binding: null } }, locale))
  check(note.includes(knowledge.author.person) && !note.includes('u1') && sources.includes(knowledge.recordedBy.relayed) && !sources.includes(knowledge.access.kind.agent) && !sources.includes('u1'), `so do a note and the source of a way in (${locale})`, note + sources)
}

// ---- what is in a cluster: an agent's value that differs, in the columns made of several facts ----
for (const locale of ['en', 'pl'] as const) {
  const { knowledge, common } = messages[locale]
  let id = 0
  const fact = (key: string, value: unknown, more: object = {}) => ({ fact_id: `f${id++}`, key, value, source: 'collected', conflict: false, agent: null, collected_at: null, uploaded_by: null, ...more })
  const saying = (value: unknown) => ({ conflict: true, agent: { value, author: 'claude:1', uploaded_by: null } })
  const facts = ref<unknown[]>([])
  provide({ useRecordFacts: () => ({ facts, total: ref(9), state: ref('ready'), load: () => {} }), useRoute: () => ({ params: { device: 'd', id: 'i' }, query: {}, path: '/incidents/d/i' }), useTemplateRef: () => ref(null) })
  const show = async (list: unknown[]) => {
    facts.value = list
    return render('RecordContents', { system: 's', record: { host_id: 'c', kind: 'cluster', machine_name: 'c', current_facts: list.length }, open: true }, locale)
  }
  const cell = (html: string, column: string) => textOf(html.split(`data-label="${column}"`)[1]?.split('</td>')[0]?.replace(/^>/, '') ?? '')
  const { column } = knowledge.contents
  let html = await show([fact('ns[shop].gitops[argocd:shop].automated', true), fact('ns[shop].gitops[argocd:shop].suspended', null, { value: false, ...saying(true) }), fact('ns[shop].exists', true, saying(false)), fact('k8s.storageclass[gp3]', 'ebs.csi.aws.com', saying('ebs.csi.aws.com, default'))])
  const [sync, exists, properties] = [cell(html, column.gitops_sync), cell(html, column.ns_exists), cell(html, column.storageclass_properties)]
  check(sync.includes(knowledge.sync.running) && sync.includes(knowledge.conflict) && sync.includes(`${knowledge.contents.agentValue} ${knowledge.sync.suspended}`), `the column of the synchronisation says what an agent recorded (${locale})`, sync)
  check(exists.includes(common.yes) && exists.includes(knowledge.conflict) && exists.includes(`${knowledge.contents.agentValue} ${common.no}`), `so does the one that says a namespace is missing, also when only the agent says so (${locale})`, exists)
  check(properties.includes(knowledge.conflict) && properties.includes(`${knowledge.contents.agentValue} ${knowledge.contents.isDefault}`), `and the one of a storage class's properties (${locale})`, properties)
  html = await show([fact('ns[shop].gitops[argocd:shop].suspended', true, { source: 'agent', agent: { author: 'claude:1' } }), fact('ns[shop].gitops[argocd:shop].automated', true, { confidence: 'to_confirm', ...saying(false) })])
  const alone = cell(html, column.gitops_sync)
  check(alone.includes(knowledge.sync.suspended) && alone.includes(knowledge.recordedBy.agent) && alone.includes(knowledge.access.toConfirm) && !alone.includes(knowledge.conflict), `a value only an agent recorded, or that waits for a confirmation, says so, and a difference that changes nothing in the column is no conflict (${locale})`, alone)
  html = await show([fact(`ns[sh${RLO}op].workload[deploy/we${RLO}b]`, 'x'), fact(`od${RLO}d.key`, 'x')])
  check(!HIDDEN.test(html) && html.split('U+202E').length === 4, `the names of a namespace, of a workload and of a key show a hidden character as its code (${locale})`, html)
}

// ---- a way in that waits for a confirmation: the way, or only its route ----
{
  const { waitsFor } = globalThis as any
  const source = (field: string, kind: string, more: object = {}) => ({ field, kind, confidence: null, gone_at: null, author: 'claude:1', fact_id: field + kind, value: 1, basis: null, date: null, ...more })
  const entry = (sources: unknown[], more: object = {}) => ({ protocol: 'vnc', id: 'x', address: 'a', port: null, display: 1, via: 'j@g:22', url: null, reached_from: [], needs_confirmation: true, winner: 'person', sources, ...more })
  const mine = source('display', 'person', { author: 'user:u1' })
  check(waitsFor(entry([mine, source('display', 'agent'), source('via', 'agent')])) === 'route' && waitsFor(entry([mine, source('via', 'configuration', { confidence: 'to_confirm' })])) === 'route', 'an address a person entered with a route an agent added waits for the route alone')
  check(waitsFor(entry([source('display', 'agent'), source('via', 'agent')])) === 'entry' && waitsFor(entry([source('port', 'configuration', { confidence: 'to_confirm' })])) === 'entry' && waitsFor(entry([mine], { needs_confirmation: false })) === null, 'one whose address waits too waits as a whole, and a confirmed one does not')
  for (const locale of ['en', 'pl'] as const) {
    const { access, recordedBy } = messages[locale].knowledge
    const show = async (one: unknown) => textOf(await render('HostAccess', { hosts: [{ host_id: 'h', machine_name: 'web1', entries: [one] }] }, locale))
    const [route, whole, relayed] = [await show(entry([mine, source('via', 'agent')])), await show(entry([source('display', 'agent')], { winner: 'agent' })), await show(entry([source('display', 'agent', { author: 'relayed-by:u1' })], { winner: 'agent' }))]
    check(route.includes(access.kind.person) && route.includes(access.routeToConfirm) && !route.includes(access.toConfirm) && whole.includes(access.toConfirm) && !whole.includes(access.routeToConfirm), `the state of a way in says which of the two waits (${locale})`, route)
    check(!relayed.includes(access.kind.agent) && relayed.includes(recordedBy.relayed), `and does not call a value passed on for somebody else an agent's (${locale})`, relayed)
  }
}

// ---- the forward of a web panel and the states of a core's login ----
provide({ useLabel: (await import('../app/composables/useLabel')).useLabel })
for (const locale of ['en', 'pl'] as const) {
  const { access } = messages[locale].knowledge
  const entry = (more: object) => ({ protocol: 'web', id: 'p', address: null, port: null, display: null, url: 'http://grafana:3000', via: null, reached_from: [], needs_confirmation: false, winner: 'person', sources: [], ...more })
  const show = async (more: object) => textOf(await render('HostAccess', { hosts: [{ host_id: 'h', machine_name: 'web1', entries: [entry(more)] }] }, locale))
  for (const [field, value, parts] of [
    ['kubernetes', 'monitoring/pod/grafana:3000', ['grafana', 'monitoring', '3000']],
    ['aws_ssm', 'i-01234567/db.example:5432', ['i-01234567', 'db.example', '5432']],
    ['gcp_iap', 'europe-west1-b/panel:8443', ['europe-west1-b', 'panel', '8443']],
    ['azure_bastion', 'net-rg/shop-bastion/vm-rg/shop-vm:443', ['shop-bastion', 'shop-vm', '443']],
  ] as const) {
    const text = await show({ [field]: value })
    check(text.includes(access.route.through[field]) && parts.every((part) => text.includes(part)) && !text.includes('{'), `a way through ${field} says what it goes through and reaches (${locale})`, text)
  }
  const plain = await show({})
  check(!Object.values(access.route.through).some((words) => plain.includes(words as string)), `and an entry without a forward says none (${locale})`, plain)
  for (const state of ['needs_person', 'tool_missing', 'failed'] as const) {
    const text = textOf(await render('StateBadge', { group: 'bindingState', value: state }, locale))
    check(text.includes(messages[locale].bindingState[state]), `the state ${state} has its words (${locale})`, text)
  }
}

// ---- the web panels on the page of a cluster or a cloud account ----
for (const locale of ['en', 'pl'] as const) {
  const { panels: words, access } = messages[locale].knowledge
  const panel = { protocol: 'web', id: 'grafana', address: null, port: null, display: null, url: 'http://grafana:3000/', product: 'Grafana', label: null, account: null, domain: null, via: null, kubernetes: 'monitoring/service/grafana:3000', reached_from: [], last_used: null, conflict: false, outdated: null, needs_confirmation: false, retired: false, winner: 'person', sources: [], binding: null }
  const about = { version: null, distribution: null, namespaces: null, account: null, partition: null, alias: null, eks: null }
  const show = async (panels: unknown[], hidden: number) => {
    const data = { v: 1, host_id: 'c', kind: 'cluster', provider: null, label: 'prod', identity: 'confirmed', about, addresses: [], fingerprints: [], authorities: [], production: { record: null, confirmed: false }, placements: [], hidden_placements: 0, first_seen_at: null, last_seen_at: null, last_seen_by: { user: null, device: null }, ways: [], hidden_ways: 0, panels, hidden_panels: hidden, related: [], hidden_related: 0 }
    provide({ useRoute: () => ({ params: { record: 'c' }, query: {}, path: '/knowledge/records/c' }), useDirectory: () => ({ systemWords: () => null }), useApi: () => ({ data: ref(data), state: ref('ready'), detail: ref(null), reload: () => {} }) })
    const html = await render('pages/knowledge/records/[record].vue', {}, locale, { PageHead: { render: () => null } })
    return html.split('aria-labelledby="record-panels"')[1]?.split('</section>')[0] ?? null
  }
  const others = (n: string) => words.hidden.replace('{n}', n)
  const all = await show([panel], 0)
  check(!!all && textOf(all).includes(words.title) && all.includes('data-access-route') && ['Grafana', 'monitoring', 'http://grafana:3000/'].every((part) => all.includes(part)) && !all.includes('data-hidden'), `a panel is listed with its address and its route (${locale})`, all)
  check(!!all && !textOf(all).includes(messages[locale].knowledge.host + access.protocol) && !all.includes('<caption') && /<th scope="row"[^>]*>[^<]*<span class="cell-sub"><code>grafana</.test(all), `without a column that names the record: the panel's own identifier heads its row (${locale})`, all)
  const some = await show([panel], 2)
  check(!!some && some.includes('data-access-entry') && textOf(some).includes(others('2')) && />3<\/span>/.test(some), `with those of others counted (${locale})`, some)
  const none = await show([], 2)
  check(!!none && !none.includes('<table') && textOf(none).includes(others('2')), `only others' panels: the number and no table (${locale})`, none)
  check((await show([], 0)) === null, `and without panels there is no section (${locale})`)
  const unnamed = await show([{ ...panel, url: null }], 0)
  check(!!unnamed && !textOf(unnamed).includes(access.hostAddress), `a panel whose address is not known has no "host's own address" (${locale})`, unnamed)
}

// ---- incidents that are not one secret ----
for (const locale of ['en', 'pl'] as const) {
  const { incidents } = messages[locale]
  const rest = incidents.tooManyRest.split('{count}')[1]
  const many = async (more: Record<string, unknown>) => textOf(await render('IncidentExcerpt', { incident: row({ excerpt_missing: 'too_many', ...more }) }, locale))
  check((await many({ occurrences: 7 })).includes(rest), `an incident that may stand for all secrets behind the first 100 says so (${locale})`)
  check(!(await many({ occurrences: 1 })).includes(rest) && !(await many({ occurrences: 7, subject: { kind: 'command', text: 'env' } })).includes(rest), `one that cannot does not (${locale})`)
  for (const [rule, title, text] of [['hook.unchecked.too-large', 'uncheckedLarge', 'uncheckedLargeText'], ['hook.unchecked.unreadable', 'uncheckedUnread', 'uncheckedUnreadText'], ['hook.unchecked.newer', 'unchecked', 'uncheckedText']] as const) {
    const said = textOf(await detail(row({ rule, secret_type: 'unchecked', excerpt_missing: 'not_checked' }), locale))
    check(!said.includes(incidents.notSeen) && [title, text, 'uncheckedNext', 'uncheckedReached'].every((key) => said.includes(incidents[key])) && !said.includes(incidents.neverSecret), `${rule} says what happened and what to do (${locale})`, said)
  }
  const background = textOf(await render('IncidentExcerpt', { incident: row({ rule: 'text.secret.output.token', excerpt_missing: 'not_checked', subject: { kind: 'command', text: 'kubectl create token x' } }) }, locale))
  check(background.includes(incidents.notSeen) && !background.includes(incidents.missing.not_checked), `a command in the background whose output nobody saw is not called too large or unreadable (${locale})`, background)
}

// ---- a value sent by somebody other than the first reporter ----
for (const [locale, words] of [['en', 'Sent by Bob, not by the first reporter'], ['pl', 'Przesłane przez: Bob, nie przez pierwszego zgłaszającego']] as const) {
  const fact = (more: Record<string, unknown>) => ({ key: 'k', value: 'v', source: 'collected', uploaded_by: { id: 'b', name: 'Bob' }, ...more })
  const said = textOf(await render('ContentValue', { fact: fact({ other_reporter: true }) }, locale))
  check(said.includes(words), `such a value names its sender in words (${locale})`, said)
  check(textOf(await render('ContentValue', { fact: fact({ other_reporter: false }) }, locale)) === 'v' && textOf(await render('ContentValue', { fact: fact({}) }, locale)) === 'v', `a value of the first reporter, or of an older server, does not (${locale})`)
  const both = textOf(await render('FactSender', { facts: [fact({ other_reporter: true }), undefined, fact({ other_reporter: true })] }, locale))
  check(both.split('Bob').length === 2, `a cell of two facts names one sender once (${locale})`, both)
  const [his, hers] = [fact({ other_reporter: true }), fact({ other_reporter: false, uploaded_by: { id: 'a', name: 'Ann' } })]
  const all = messages[locale].knowledge.sentByAll.replace('{who}', 'Bob')
  const above = async (facts: unknown[]) => textOf(await render('SenderHint', { facts }, locale))
  check((await above([his, his])).includes(all) && !(await above([his, hers])).includes(all) && (await above([his, hers])).includes(messages[locale].knowledge.sentByHint) && (await above([hers])) === '', `a list of one other sender's values says it once, a mixed one explains the notes, the usual one says nothing (${locale})`)
  // An agent's value beside a collected one: each names its own sender.
  const agent = (more: Record<string, unknown>) => ({ value: 'w', author: 'claude:1', basis: 'b', channel: 'ssh', session: null, recorded_at: null, device: null, ...more })
  const [bobs, anns] = [agent({ other_reporter: true, uploaded_by: { id: 'b', name: 'Bob' } }), agent({ other_reporter: false, uploaded_by: { id: 'a', name: 'Ann' } })]
  const mixed = { ...hers, conflict: true, agent: bobs }
  const reverse = { ...his, conflict: true, agent: anns }
  const same = { ...his, conflict: true, agent: bobs }
  const hint = messages[locale].knowledge.sentByHint
  const [cell, turned] = [textOf(await render('ContentValue', { fact: mixed }, locale)), textOf(await render('ContentValue', { fact: reverse }, locale))]
  check(cell.split(words).length === 2 && cell.indexOf(words) > cell.indexOf(messages[locale].knowledge.contents.agentValue), `an agent's value of another sender names them beside it (${locale})`, cell)
  check(turned.split(words).length === 2 && turned.indexOf(words) < turned.indexOf(messages[locale].knowledge.contents.agentValue), `and only the collected value does when that one is theirs (${locale})`, turned)
  check((await above([hers, mixed])) === hint && (await above([his, reverse])) === hint && (await above([his, same])).includes(all), `the sentence above counts the agents' values (${locale})`, await above([his, reverse]))
}

// ---- the page of one system: other systems the reader may not read, and two senders of one key ----
{
  const none = { template: '', render: () => null }
  const list = { apiQuery: ref({}), values: ref({ history: '', include_gone: '' }), cleared: ref(null), active: ref([]), location: () => '/' }
  provide({ useRoute: () => ({ params: { system: 's' }, query: {}, path: '/knowledge/s' }), useListQuery: () => list, useWorkspaces: () => ({ any: ref(false), path: () => null }), useDirectory: () => ({ systemName: () => null, systemWords: () => null, hostName: () => null, targetKind: () => null }) })
  const part = { scope: { namespaces: [], regions: [], tags: {}, resource_groups: [] }, production: null }
  const record = (id: string, more: object) => ({ host_id: id, kind: 'host', machine_name: id, addresses: [], fingerprints: [], first_seen_at: null, last_seen_at: null, current_facts: 1, system_ids: ['s'], shared: [], ...more })
  const agent = { fact_id: 'a', value: 'w', author: 'claude:1', basis: 'b', channel: 'ssh', session: null, recorded_at: null, device: null, uploaded_by: { id: 'b', name: 'Bob' }, other_reporter: true }
  const fact = { fact_id: 'f', host_id: 'm', key: 'k', value: 'v', collected_value: 'v', source: 'collected', conflict: true, agent, uploaded_by: { id: 'a', name: 'Ann' }, other_reporter: false }
  for (const locale of ['en', 'pl'] as const) {
    const { knowledge } = messages[locale]
    const show = async (more: object, facts: unknown[] = []) => {
      const hosts = [record('m', more), record('c', { kind: 'cluster', provider: null, ...part, ...more })]
      const answer = { system: { system_id: 's', name: 'S', areas: [], hosts: 1, records: 1 }, hosts, documents: [], items: facts, total: facts.length, page: 1, limit: 50 }
      provide({ useApi: (request: () => { path: string }) => ({ data: ref(request().path.endsWith('/access') ? { hosts: [] } : answer), state: ref('ready'), detail: ref(null), busy: ref(false), reload: () => {} }) })
      return render('pages/knowledge/[system]/index.vue', {}, locale, { FilterForm: none, SortHeader: none, ListPagination: none, RecordContents: none })
    }
    const said = knowledge.alsoInHidden.replace('{n}', '2')
    const hidden = textOf(await show({ hidden_systems: 2 }))
    check(hidden.split(said).length === 3, `the page of a system counts the systems the reader may not read, for a machine and for a cluster (${locale})`, hidden)
    check(!(await show({ hidden_systems: 0 })).includes('data-hidden') && !(await show({})).includes('data-hidden'), `and says nothing where there are none (${locale})`)
    const sides = textOf(await show({}, [fact]))
    const words = knowledge.sentBy.replace('{who}', 'Bob')
    check(sides.split(words).length === 2 && sides.indexOf(words) > sides.indexOf(knowledge.agentSays) && sides.includes(knowledge.sentByHint), `an agent's value beside the collector's names its sender on the page (${locale})`, sides.slice(sides.indexOf(knowledge.sentByHint)))
  }
}

// ---- the registry and the downloads of an operator ----
{
  const list = { apiQuery: ref({}), values: ref({}), cleared: ref(null), active: ref([]) }
  const none = { template: '', render: () => null }
  const lead = { props: ['lead'], inheritAttrs: false, render(this: any) { return this.lead } }
  provide({ useListQuery: () => list, useWorkspaces: () => ({ any: ref(false), path: () => null }), useDirectory: () => ({ systemOptions: ref([]), systemWords: () => null, hostName: () => null }), useDevices: () => ref([]), KNOWLEDGE_VIEWS: [] })
  const page = async (file: string, items: unknown[], everybody: boolean, locale: 'en' | 'pl') => {
    provide({ useSession: () => ({ me: ref({}), everybody: ref(everybody) }), useApi: () => ({ data: ref({ items, total: items.length, page: 1, limit: 50 }), state: ref('ready'), detail: ref(null), busy: ref(false), reload: () => {} }) })
    return textOf(await render(file, {}, locale, { FilterForm: none, SortHeader: none, ListPagination: none, PageHead: lead }))
  }
  const host = (more: object) => ({ host_id: 'h', kind: 'host', machine_name: 'web1', addresses: [], fingerprints: [], last_seen_at: null, system_ids: ['s'], ...more })
  const system = (more: object, of: object) => ({ system_id: 's', name: 'S', prefix: 'ml', areas: [], adopted: false, created: { by: null, user: null, device: null, at: null }, first_seen_at: null, last_seen_at: null, shared: [], collision: null, hosts: [host(of)], ...more })
  for (const locale of ['en', 'pl'] as const) {
    const { knowledge } = messages[locale]
    const hidden = await page('pages/knowledge/registry.vue', [system({ collision: { hosts: [], prefix: [], hidden: 1 } }, { hidden_systems: 2 })], false, locale)
    check(hidden.includes(knowledge.collisionHidden.replace('{n}', '1')) && !hidden.includes(knowledge.noCollision) && hidden.includes(knowledge.alsoIn) && hidden.includes(knowledge.alsoInHidden.replace('{n}', '2')), `the registry says that there are systems the reader may not read, in place of no collision (${locale})`, hidden)
    const plain = await page('pages/knowledge/registry.vue', [system({}, { hidden_systems: 0 })], true, locale)
    check(plain.includes(knowledge.noCollision) && !plain.includes(knowledge.alsoIn), `and nothing of the kind where there are none (${locale})`, plain)
    const [own, all] = [await page('pages/knowledge/downloads.vue', [], false, locale), await page('pages/knowledge/downloads.vue', [], true, locale)]
    check(own.includes(knowledge.downloadsOwn) && own.includes(knowledge.downloadsEmptyOwn) && !own.includes(knowledge.downloadsAll) && all.includes(knowledge.downloadsAll) && !all.includes(knowledge.downloadsOwn), `the downloads say whose they are, by the reader's role (${locale})`, own)
  }
}

// ---- a system the reader may not read, or the server does not know, and one without a known name ----
{
  provide({ useDirectory: () => ({ systemWords: (_: string, name?: string | null) => name ?? null, hostName: () => null, targetKind: () => null }) })
  for (const locale of ['en', 'pl'] as const) {
    const { common } = messages[locale]
    const system = async (props: object) => render('SystemRef', { id: 'sys-1', ...props }, locale)
    const [hidden, unnamed, named] = [await system({ name: null, hidden: true }), await system({ name: null, hidden: false }), await system({ name: 'Billing', hidden: false })]
    check(textOf(hidden).includes(common.systemHidden) && textOf(hidden).includes(common.systemHiddenHint) && !textOf(hidden).includes(common.nameNotKnown) && !/<a[ >]/.test(hidden), `a system the reader may not read is called that, without a link to it (${locale})`, hidden)
    check(textOf(unnamed).includes(common.nameNotKnown) && !textOf(unnamed).includes(common.systemHidden) && textOf(named).includes('Billing') && !textOf(named).includes(common.systemHidden), `one without a known name is not (${locale})`, unnamed)
    const database = textOf(await render('DatabaseRef', { id: 'system:sys-1', systemId: 'sys-1', systemName: null, systemHidden: true, withId: false }, locale))
    check(database.includes(common.systemHidden), `the database of such a system says the same (${locale})`, database)
  }
}

// ---- a command in words ----
{
  const command = 'kubectl get deployments,statefulsets,daemonsets -o json\n  --all-namespaces'
  const html = await render('CommandText', { text: command })
  const whole = [...html.matchAll(/<span class="word">(.*?)<\/span>/g)].map((m) => m[1])
  check(textOf(html) === command && ['kubectl', 'deployments,', 'daemonsets', '--all-namespaces'].every((word) => whole.includes(word)), 'the words of a source command stay whole, a list of names breaks between two of them, and nothing in it changes', html)
}

// ---- an empty list ----
for (const active of [[], ['q']]) {
  const said = textOf(await render('ListEmpty', { list: { active: ref(active), cleared: ref('/') }, empty: 'none', scope: 'only yours' }))
  check(said.includes('only yours'), `an operator's empty list says which systems it holds${active.length ? ', after a search too' : ''}`, said)
}

process.exit(fails ? 1 : 0)
