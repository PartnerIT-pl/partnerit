// Unit checks of the server's pages: text of other people is shown with its invisible characters as codes and its direction kept to
// itself (JsonBlock, the values of facts, the name of a tool), a sign-out the server did not confirm keeps the visitor where they
// are, the sign-in page names the device of the very query it sends, a value of an unexpected shape is shown whole, and the
// texts of incidents that were not checked, or stand for several secrets, say so. No server and no browser. Run as
// `npx tsx tests/pages-unit.ts`.
import { ref } from 'vue'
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
  let answer: () => Promise<unknown> = async () => ({ ok: true, status: 200 })
  provide({ useState: (key: string, init: () => unknown) => (state[key] ??= ref(init())), useRouter: () => ({ replace: async () => {} }), window: { location } })
  const { useSession } = await import('../app/composables/useSession')
  const real = globalThis.fetch
  globalThis.fetch = (() => answer()) as never
  const attempt = async (given: () => Promise<unknown>) => {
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
  const DEVICE = { name: 'WS-01', registeredAt: '2026-12-01T10:00:00.000Z', enrolled: true }
  const open = (fullPath: string, device: unknown, status = 400) => {
    asked.length = sent.length = 0
    provide({
      definePageMeta: () => {}, useHead: () => {}, onMounted: () => {}, useRoute: () => ({ fullPath }), statusOf: (e: any) => e?.statusCode ?? 0,
      window: { location: { search: `?${fullPath.split('#')[0]!.split('?').slice(1).join('?')}`, href: '' } },
      useFetch: async (_: string, o: any) => { asked.push(o.query.oauth_query); return { data: ref(device), error: ref(device ? null : { statusCode: status }), refresh: async () => {} } },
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
  open(`/login?${QUERY}`, DEVICE)
  html = await render('pages/login.vue')
  check(html.includes('WS-01') && html.includes('<form') && !html.includes('data-blocked'), 'a named device is shown above the form', html)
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
    check([title, text, 'uncheckedNext', 'uncheckedReached'].every((key) => said.includes(incidents[key])) && !said.includes(incidents.neverSecret), `${rule} says what happened and what to do (${locale})`, said)
  }
}

// ---- an empty list ----
for (const active of [[], ['q']]) {
  const said = textOf(await render('ListEmpty', { list: { active: ref(active), cleared: ref('/') }, empty: 'none', scope: 'only yours' }))
  check(said.includes('only yours'), `an operator's empty list says which systems it holds${active.length ? ', after a search too' : ''}`, said)
}

process.exit(fails ? 1 : 0)
