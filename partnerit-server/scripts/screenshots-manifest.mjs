// What scripts/screenshots.mjs takes pictures of: every page of the server in every state a visitor can meet.
//
// A shot: `name` (the file name), `path` (an address, or a function of the run's context that finds one), `role` (an
// account of the preview, or null for a visitor without a session), and optionally:
//   steps(page, context)   what to do on the page before the picture (type, press, click)
//   ready / after          an expression that must hold in the page before the checks run (after the steps)
//   block                  addresses that fail, to show what a view does when the server does not answer
//   variants               the variants to take (default: light, dark, small, scale, forced, pl)
//   full: false            the window only (for dialogs and menus, which belong to the window, not to the page)
//   allow                  texts of page-check findings that are expected in this shot
//   keyboard: false        leave the shot out of the focus-order walk
//
// The accounts and identifiers come from the preview's state file; nothing here is a real credential.

const MAIN = ['light', 'dark', 'small', 'scale', 'forced', 'pl']
const STATE = ['light', 'dark', 'small']
const ONE = ['light']
/** The pages of clusters and accounts also at the small window of the application's rule (800x600) and at a wide one. */
const TARGETS = [...MAIN, 'pl-dark', 'narrow', 'wide']

const password = (context, role) => context.state.accounts[role].password
const email = (context, role) => context.state.accounts[role].email

/** The first incident of the list that passes the test, as the address of its page. */
const incident = (query, test = () => true) => async (context) => {
  const page = await context.api('manager', `/api/manager/incidents?limit=200&${query}`)
  const row = page.items.find(test)
  if (!row) throw new Error(`the preview has no incident for ${query}`)
  return `/incidents/${encodeURIComponent(row.device.id)}/${encodeURIComponent(row.incident_id)}`
}

/** The first issue of the list that passes the test, as the address of its page. */
const issue = (test) => async (context) => {
  const page = await context.api('manager', '/api/manager/issues?limit=200&include_deleted=1')
  const row = page.items.find(test)
  if (!row) throw new Error('the preview has no such issue')
  return `/issues/${encodeURIComponent(row.device.id)}/${encodeURIComponent(row.database_id)}/${encodeURIComponent(row.issue_id)}`
}

const record = (which, device = 'a') => (context) => `/audit/${encodeURIComponent(context.state.devices[device])}/${typeof which === 'number' ? which : context.state[which]}`
const system = (which) => (context) => `/knowledge/${encodeURIComponent(context.state.systems[which])}`
const placed = (which) => (context) => `/knowledge/records/${encodeURIComponent(context.state.records[which])}`
/** Back to the top after a link scrolled the page: a picture of the whole page would draw the sticky headers where the window was. */
const toTop = (page) => page.evaluate('scrollTo(0, 0)')
const documentOf = (which, suffix = '') => (context) => `/knowledge/documents/${encodeURIComponent(`system:${context.state.systems[which]}`)}${suffix}`
const user = (role) => (context) => `/admin/users/${encodeURIComponent(context.state.accounts[role].id)}`
const owner = (role) => (context) => `/admin/devices/user/${encodeURIComponent(context.state.accounts[role].id)}`
const dialogOpen = `document.querySelector('dialog[open]')`

async function toCodeStep(page, context, role = 'manager') {
  await page.fill('#login-email', email(context, role))
  await page.fill('#login-password', password(context, role))
  await page.press('Enter')
  await page.waitFor(`document.querySelector('#login-code')`, 'the code step')
}

export const shots = [
  // ---- sign-in ----
  { name: 'login', path: '/login', role: null, variants: MAIN },
  { name: 'login-device', path: (context) => context.deviceLogin(context.state.devices.a), role: null, variants: MAIN },
  {
    name: 'login-wrong-password',
    path: '/login',
    role: null,
    variants: STATE,
    async steps(page, context) {
      await page.fill('#login-email', email(context, 'manager'))
      await page.fill('#login-password', 'not-the-password')
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-error]')`, 'the refusal')
    },
  },
  {
    name: 'login-banned',
    path: '/login',
    role: null,
    variants: ONE,
    async steps(page, context) {
      await page.fill('#login-email', email(context, 'banned'))
      await page.fill('#login-password', password(context, 'banned'))
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-error]')`, 'the refusal')
    },
  },
  {
    name: 'login-too-many',
    path: '/login',
    role: null,
    variants: ONE,
    async steps(page, context) {
      await page.fill('#login-email', email(context, 'manager'))
      for (let attempt = 0; attempt < 5; attempt++) {
        await page.fill('#login-password', `not-the-password-${attempt}`)
        await page.press('Enter')
        await page.sleep(400)
      }
      await page.waitFor(`document.querySelector('[data-error]')`, 'the refusal')
    },
  },
  { name: 'login-link-refused', path: '/login?client_id=partnerit_dev_x&sig=wrong', role: null, variants: ['light', 'dark', 'small', 'scale', 'pl'] },
  // The server did not say which device asks, and does not say it the second time either.
  {
    name: 'login-ask-failed',
    path: '/login',
    role: null,
    variants: ['light', 'dark', 'small', 'scale', 'pl'],
    async steps(page) {
      await page.evaluate(`(() => {
        window.fetch = async () => new Response('{}', { status: 503, headers: { 'content-type': 'application/json' } })
        const { $router } = document.getElementById('__nuxt').__vue_app__.config.globalProperties
        $router.push('/setup').then(() => $router.push('/login?client_id=partnerit_dev_x&sig=x'))
        return true
      })()`)
      await page.waitFor(`document.querySelector('[data-action="ask-again"]')`, 'the button')
      await page.focus('[data-action="ask-again"]')
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-blocked] [data-error]')`, 'the second failure')
      if (!(await page.evaluate(`document.activeElement?.dataset.action === 'ask-again'`))) throw new Error('the button lost the focus')
    },
  },
  // The server takes the password and never answers: the time limit ends the wait.
  {
    name: 'login-no-answer',
    path: '/login',
    role: null,
    variants: ['light', 'small', 'pl'],
    async steps(page, context) {
      await page.evaluate(`(() => {
        const limit = AbortSignal.timeout
        AbortSignal.timeout = () => limit.call(AbortSignal, 200)
        window.fetch = (_, init) => new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason)))
        return true
      })()`)
      await page.fill('#login-email', email(context, 'manager'))
      await page.fill('#login-password', 'not-the-password')
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-error]') && document.querySelector('[type="submit"]').getAttribute('aria-disabled') === 'false'`, 'the message and the free button')
    },
  },
  { name: 'login-code', path: '/login', role: null, variants: MAIN, steps: (page, context) => toCodeStep(page, context) },
  {
    name: 'login-wrong-code',
    path: '/login',
    role: null,
    variants: STATE,
    async steps(page, context) {
      await toCodeStep(page, context)
      await page.fill('#login-code', '000 000')
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-error]')`, 'the refusal')
    },
  },
  {
    name: 'login-step-expired',
    path: '/login',
    role: null,
    variants: STATE,
    async steps(page, context) {
      await toCodeStep(page, context)
      await page.clearCookies()
      await page.fill('#login-code', '123456')
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-error]')`, 'the refusal')
    },
  },

  // ---- first-login setup ----
  { name: 'setup-password', path: (context) => context.invite('invited'), role: null, variants: MAIN },
  {
    name: 'setup-passwords-differ',
    path: (context) => context.invite('invited'),
    role: null,
    variants: ONE,
    async steps(page) {
      await page.fill('#setup-new', 'preview-only-fake-password-1')
      await page.fill('#setup-repeat', 'preview-only-fake-password-2')
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-error]')`, 'the message')
    },
  },
  {
    name: 'setup-invalid-link',
    path: '/setup?token=not-a-token&email=preview-nobody%40example.invalid',
    role: null,
    variants: STATE,
    async steps(page) {
      await page.fill('#setup-new', 'preview-only-fake-password-1')
      await page.fill('#setup-repeat', 'preview-only-fake-password-1')
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-error]')`, 'the refusal')
    },
  },
  {
    // The page loaded again after the link set the password: it goes on with the second factor.
    name: 'setup-reloaded',
    path: (context) => context.invite('invited'),
    role: null,
    variants: STATE,
    async steps(page, context) {
      await page.fill('#setup-new', password(context, 'manager'))
      await page.fill('#setup-repeat', password(context, 'manager'))
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-totp-key]')`, 'the key')
      await page.evaluate('location.reload()')
      await page.waitFor(`document.querySelector('[data-form="enrol"]')`, 'the form that asks for the password that is set')
    },
  },
  {
    name: 'setup-key',
    path: (context) => context.invite('invited'),
    role: null,
    variants: MAIN,
    async steps(page, context) {
      await page.fill('#setup-new', password(context, 'manager'))
      await page.fill('#setup-repeat', password(context, 'manager'))
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-totp-key]')`, 'the key')
    },
  },
  {
    name: 'setup-done',
    path: (context) => context.invite('invited'),
    role: null,
    variants: STATE,
    async steps(page, context) {
      await page.fill('#setup-new', password(context, 'manager'))
      await page.fill('#setup-repeat', password(context, 'manager'))
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-totp-key]')`, 'the key')
      const key = (await page.text('[data-totp-key]')).replace(/\s+/g, '')
      await page.fill('#setup-code', context.totp(key))
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-done]')`, 'the end of the setup')
    },
  },
  { name: 'setup-second-factor', path: '/setup', role: null, variants: STATE },

  // ---- the shell ----
  { name: 'shell-menu', path: '/incidents', role: 'admin', variants: ['small', 'scale'], full: false, steps: (page) => page.click('.nav-toggle'), keyboard: false },
  { name: 'shell-account', path: '/incidents', role: 'lead', variants: ['light', 'dark', 'small', 'scale', 'forced', 'pl', 'pl-dark'], full: false, steps: (page) => page.click('.account-toggle'), keyboard: false },
  // The account panel's way out reached with the keyboard (job-vgj): Tab from the open panel's button until Sign out
  // has the focus; the step fails when the button and its focus ring (0.25rem of room) are not wholly inside both the
  // panel and the window.
  {
    name: 'shell-account-sign-out',
    path: '/incidents',
    role: 'lead',
    variants: ['scale', 'small', 'pl'],
    full: false,
    keyboard: false,
    async steps(page) {
      await page.click('.account-toggle')
      await page.focus('.account-toggle')
      for (let i = 0; i < 10 && !(await page.evaluate(`document.activeElement?.dataset.action === 'sign-out'`)); i++) await page.press('Tab')
      await page.sleep(150)
      const where = await page.evaluate(`(() => {
        const b = document.activeElement, p = document.getElementById('account-panel')
        if (b?.dataset.action !== 'sign-out') return 'Tab did not reach Sign out'
        const ring = 0.25 * parseFloat(getComputedStyle(document.documentElement).fontSize)
        const r = b.getBoundingClientRect(), q = p.getBoundingClientRect()
        // The page behind the panel stays where it was: only the panel scrolls to bring the button in (job-osn).
        if (scrollY !== 0) return 'the page behind the panel scrolled by ' + Math.round(scrollY) + ' px'
        return r.top - ring >= q.top - 0.5 && r.bottom + ring <= q.bottom + 0.5 && r.top >= 0 && r.bottom <= innerHeight + 0.5
          ? 'ok'
          : 'Sign out ' + Math.round(r.top) + '-' + Math.round(r.bottom) + ', panel ' + Math.round(q.top) + '-' + Math.round(q.bottom) + ', window ' + innerHeight
      })()`)
      if (where !== 'ok') throw new Error(where)
    },
  },
  // The server does not confirm the sign-out: the panel says so and the button is still there.
  {
    name: 'shell-sign-out-failed',
    path: '/incidents',
    role: 'lead',
    variants: ['light', 'dark', 'small', 'scale', 'pl', 'pl-dark'],
    full: false,
    keyboard: false,
    block: ['*/api/auth/sign-out'],
    allow: ['Failed to load resource', 'net::ERR'],
    async steps(page) {
      await page.click('.account-toggle')
      await page.focus('[data-action="sign-out"]')
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-sign-out-failed]')`, 'the notice')
      await page.sleep(150)
      const where = await page.evaluate(`(() => {
        const b = document.activeElement, r = b.getBoundingClientRect()
        return b.dataset.action === 'sign-out' && location.pathname === '/incidents' && r.bottom <= innerHeight + 0.5 ? 'ok' : 'Sign out is not in view, or has lost the focus'
      })()`)
      if (where !== 'ok') throw new Error(where)
    },
  },
  // The server has not answered the sign-out yet: the button says so.
  {
    name: 'shell-signing-out',
    path: '/incidents',
    role: 'lead',
    variants: ['light', 'dark', 'pl', 'scale'],
    full: false,
    keyboard: false,
    async steps(page) {
      await page.click('.account-toggle')
      await page.evaluate('window.fetch = () => new Promise(() => {}); true')
      await page.focus('[data-action="sign-out"]')
      await page.press('Enter')
      await page.waitFor(`document.querySelector('[data-action="sign-out"][aria-disabled="true"]')`, 'the busy button')
    },
  },
  { name: 'home-operator', path: '/', role: 'operatorA', variants: ONE, ready: `location.pathname === '/incidents'` },
  { name: 'home-admin', path: '/admin', role: 'admin', variants: ONE, ready: `location.pathname === '/admin/users'` },
  { name: 'home-signed-out', path: '/', role: null, variants: ONE, ready: `location.pathname === '/login'` },
  { name: 'home-no-second-factor', path: '/incidents', role: 'noSecondFactor', variants: ONE, ready: `location.pathname === '/setup'` },

  // ---- incidents ----
  { name: 'incidents', path: '/incidents', role: 'manager', variants: MAIN },
  // Every state, also a refused one, and a system without a name: the widest rows of the table (job-z31z).
  { name: 'incidents-hundred', path: '/incidents?limit=100', role: 'manager', variants: ['light', 'dark', 'pl'] },
  { name: 'incidents-format', path: '/incidents?conversation=conv-a-04&sort=detected_at&order=desc', role: 'manager', variants: [...MAIN, 'pl-dark'] },
  { name: 'incidents-page-2', path: '/incidents?limit=25&page=2&sort=state&order=asc', role: 'manager', variants: STATE },
  { name: 'incidents-filtered', path: '/incidents?state=open&reached_model=yes&from=2026-11-01', role: 'manager', variants: MAIN },
  { name: 'incidents-no-match', path: '/incidents?user=nobody-here', role: 'manager', variants: STATE },
  { name: 'incidents-invalid', path: '/incidents?from=yesterday', role: 'manager', variants: STATE },
  // Incidents in a system the reader may not read: neither its name nor whether it exists is said.
  { name: 'incidents-hidden-system', path: '/incidents?system=66666666-6666-4666-8666-666666666666', role: 'operatorB', variants: STATE },
  {
    name: 'incident-hidden-system',
    path: async (context) => {
      const [row] = (await context.api('operatorB', '/api/manager/incidents?system=66666666-6666-4666-8666-666666666666')).items
      return `/incidents/${encodeURIComponent(row.device.id)}/${encodeURIComponent(row.incident_id)}`
    },
    role: 'operatorB',
    variants: STATE,
  },
  { name: 'incidents-error', path: '/incidents', role: 'manager', variants: STATE, block: ['*/api/manager/incidents*'], allow: ['Failed to load resource', 'net::ERR'] },
  // What became of a command with a secret, from the incident's `command`.
  ...['ran', 'held', 'refused'].map((command) => ({ name: `incident-command-${command}`, path: incident('conversation=conv-a-05', (row) => row.incident_id === `inc-a-command-${command}`), role: 'manager', variants: command === 'ran' ? MAIN : ['light', 'pl'] })),
  // The lists of one workspace: every row's system is in it.
  { name: 'incidents-workspace', path: (context) => `/incidents?workspace=${context.state.workspaces.client}`, role: 'manager', variants: [...STATE, 'pl'] },
  { name: 'incident-cluster', path: incident('conversation=conv-a-06'), role: 'manager', variants: [...MAIN, 'pl-dark'] },
  { name: 'incidents-operator', path: '/incidents', role: 'operatorA', variants: ['light', 'dark', 'small', 'pl'] },
  { name: 'incidents-admin', path: '/incidents', role: 'admin', variants: ['light', 'dark', 'pl'] },
  { name: 'incidents-empty', path: '/incidents', role: 'newcomer', variants: STATE },
  { name: 'incident-confirmed', path: incident('state=confirmed', (row) => row.reached?.model === 'yes'), role: 'manager', variants: MAIN },
  { name: 'incident-open', path: incident('state=open', (row) => row.secret_type !== 'unchecked'), role: 'manager', variants: STATE },
  { name: 'incident-unchecked', path: incident('rule=hook.unchecked.too-large'), role: 'manager', variants: MAIN },
  { name: 'incident-unreadable', path: incident('rule=hook.unchecked.unreadable'), role: 'manager', variants: ['light', 'dark', 'small', 'scale', 'pl'] },
  { name: 'incident-rest', path: incident('conversation=conv-a-05', (row) => row.incident_id === 'inc-a-ctx-rest'), role: 'manager', variants: ['light', 'dark', 'small', 'scale', 'pl'] },
  { name: 'incident-background', path: incident('conversation=conv-a-05', (row) => row.incident_id === 'inc-a-ctx-background'), role: 'manager', variants: ['light', 'pl'] },
  { name: 'incident-refused', path: incident('state=rejected'), role: 'manager', variants: STATE },
  { name: 'incident-format-valid', path: incident('rule=text.secret.token', (row) => row.format === 'valid'), role: 'manager', variants: [...STATE, 'pl', 'pl-dark'] },
  { name: 'incident-format-invalid', path: incident('rule=text.secret.token', (row) => row.format === 'invalid'), role: 'manager', variants: ['light', 'pl'] },
  { name: 'incident-format-expired', path: incident('rule=text.secret.jwt.token', (row) => row.format === 'expired'), role: 'manager', variants: ['light', 'pl'] },
  { name: 'incident-newer-kind', path: incident('rule=text.secret.newer.key'), role: 'manager', variants: ['light', 'pl'] },
  { name: 'incidents-route', path: '/incidents?route=claude_code_tool', role: 'manager', variants: ['light', 'dark', 'small', 'scale', 'pl', 'pl-dark'] },
  { name: 'incident-route', path: incident('route=codex_tool'), role: 'manager', variants: ['light', 'dark', 'small', 'scale', 'pl', 'pl-dark'] },
  // What was found: an excerpt around a file's and a command's secret, and an incident that has only the reason.
  { name: 'incident-excerpt-file', path: incident('conversation=conv-a-05', (row) => row.incident_id === 'inc-a-ctx-file'), role: 'manager', variants: [...MAIN, 'narrow', 'pl-dark'] },
  { name: 'incident-excerpt-command', path: incident('conversation=conv-a-05', (row) => row.incident_id === 'inc-a-ctx-command'), role: 'manager', variants: ['light', 'pl'] },
  { name: 'incident-consent', path: incident('conversation=conv-a-05', (row) => row.incident_id === 'inc-a-ctx-consent'), role: 'manager', variants: ['light', 'dark', 'small', 'scale', 'pl', 'pl-dark'] },
  { name: 'incident-excerpt-none', path: incident('conversation=conv-a-05', (row) => row.incident_id === 'inc-a-ctx-nothing'), role: 'manager', variants: ['light', 'pl'] },
  { name: 'incidents-context', path: '/incidents?conversation=conv-a-05', role: 'manager', variants: [...MAIN, 'wide'] },
  { name: 'incident-missing', path: (context) => `/incidents/${context.state.devices.a}/no-such-incident`, role: 'manager', variants: STATE },

  // ---- the incidents report ----
  { name: 'report', path: '/incidents/report', role: 'manager', variants: [...MAIN, 'print'] },
  { name: 'report-period', path: '/incidents/report?from=2026-11-20&to=2026-11-30&state=confirmed&route=claude_code_tool', role: 'manager', variants: ['pl', ...STATE, 'print'] },
  { name: 'report-empty', path: '/incidents/report?from=2020-01-01&to=2020-01-31', role: 'manager', variants: STATE },
  { name: 'report-operator', path: '/incidents/report', role: 'operatorA', variants: ['light', 'print'] },

  // ---- audit ----
  { name: 'audit', path: '/audit', role: 'manager', variants: MAIN },
  { name: 'audit-filtered', path: (context) => `/audit?outcome=refused&device=${encodeURIComponent(context.state.devices.a)}`, role: 'manager', variants: STATE },
  { name: 'audit-workspace', path: (context) => `/audit?workspace=${context.state.workspaces.client}`, role: 'manager', variants: [...STATE, 'pl'] },
  { name: 'audit-operator', path: '/audit', role: 'operatorB', variants: ['light', 'small'] },
  { name: 'audit-empty', path: '/audit', role: 'newcomer', variants: ONE },
  { name: 'chains', path: '/audit/chains', role: 'manager', variants: MAIN },
  { name: 'chains-broken', path: '/audit/chains?broken=1', role: 'manager', variants: STATE },
  // The delegated sign-ins: events of the server, a list of their own beside the audit records.
  { name: 'delegations', path: '/audit/delegations', role: 'manager', variants: [...MAIN, 'pl-dark'] },
  { name: 'delegations-core', path: (context) => `/audit/delegations?device=${encodeURIComponent(context.state.devices.a2)}&state=redeemed`, role: 'manager', variants: STATE },
  { name: 'delegations-operator', path: '/audit/delegations', role: 'operatorA', variants: ['light', 'small'] },
  { name: 'delegations-empty', path: '/audit/delegations', role: 'newcomer', variants: ONE },
  { name: 'audit-record', path: record(2), role: 'manager', variants: MAIN },
  { name: 'audit-record-hidden', path: record('hiddenRecord'), role: 'manager', variants: ['light', 'dark', 'small', 'scale'] },
  { name: 'audit-record-break', path: record('brokenRecord'), role: 'manager', variants: MAIN },
  { name: 'audit-record-refused', path: record('refusedRecord'), role: 'manager', variants: STATE },
  { name: 'audit-record-withheld', path: record('withheldRecord', 'a2'), role: 'manager', variants: STATE },
  { name: 'audit-record-missing', path: record(99999), role: 'manager', variants: ONE },
  // Records of a core on a jumphost: the list names the core under the device, the record has a "Core" fact.
  { name: 'audit-core', path: (context) => `/audit?device=${encodeURIComponent(context.state.devices.core)}`, role: 'manager', variants: [...MAIN, 'pl-dark'] },
  { name: 'audit-record-core', path: record(3, 'core'), role: 'manager', variants: [...MAIN, 'pl-dark'] },

  // ---- issues ----
  { name: 'issues', path: '/issues', role: 'manager', variants: MAIN },
  { name: 'issues-filtered', path: '/issues?status=open&include_deleted=1&sort=priority&order=asc', role: 'manager', variants: STATE },
  { name: 'issues-workspace', path: (context) => `/issues?workspace=${context.state.workspaces.client}`, role: 'manager', variants: [...STATE, 'pl'] },
  { name: 'issues-operator', path: '/issues', role: 'operatorB', variants: ONE },
  { name: 'issues-empty', path: '/issues', role: 'newcomer', variants: ONE },
  { name: 'issue', path: issue((row) => row.title !== null && !row.deleted && row.status === 'closed'), role: 'manager', variants: MAIN },
  { name: 'issue-deleted', path: issue((row) => row.deleted), role: 'manager', variants: ONE },
  { name: 'issue-moved', path: issue((row) => row.issue_id === 'bil-4'), role: 'manager', variants: [...MAIN, 'pl-dark'], ready: `document.querySelector('[data-moved] a[href*="/issues/"]')` },
  { name: 'issue-moved-missing', path: issue((row) => row.issue_id === 'bil-8'), role: 'manager', variants: STATE, ready: `document.querySelector('[data-moved]')` },
  { name: 'issue-withheld', path: issue((row) => row.title === null), role: 'manager', variants: STATE },
  { name: 'issue-missing', path: (context) => `/issues/${context.state.devices.a}/${encodeURIComponent(context.state.database)}/no-such-issue`, role: 'manager', variants: ONE },

  // ---- knowledge base ----
  { name: 'knowledge', path: '/knowledge', role: 'manager', variants: MAIN },
  { name: 'knowledge-workspace', path: (context) => `/knowledge?workspace=${context.state.workspaces.client}`, role: 'manager', variants: [...STATE, 'pl'] },
  { name: 'knowledge-operator', path: '/knowledge', role: 'operatorB', variants: ONE },
  { name: 'knowledge-empty', path: '/knowledge', role: 'newcomer', variants: ['light', 'dark', 'small', 'scale', 'pl'] },
  { name: 'registry-empty-search', path: '/knowledge/registry?q=shop', role: 'newcomer', variants: ['light', 'small', 'pl'] },
  { name: 'registry', path: '/knowledge/registry', role: 'manager', variants: MAIN },
  { name: 'registry-collisions', path: '/knowledge/registry?collisions=1', role: 'manager', variants: STATE },
  // An operator sees a clone they may not read only counted (job-7t6): mail1 shares its key with build7 of station A. A system
  // with the prefix of theirs, and one that holds the same cluster, are said to exist and not named.
  { name: 'registry-workspace', path: (context) => `/knowledge/registry?workspace=${context.state.workspaces.client}`, role: 'manager', variants: [...STATE, 'pl'] },
  { name: 'registry-filtered', path: '/knowledge/registry?q=bil', role: 'manager', variants: STATE },
  { name: 'registry-operator', path: '/knowledge/registry', role: 'operatorB', variants: ['light', 'small', 'pl', 'pl-dark'] },
  { name: 'downloads', path: '/knowledge/downloads', role: 'manager', variants: MAIN },
  { name: 'downloads-operator', path: '/knowledge/downloads', role: 'operatorB', variants: ['light', 'small', 'pl'] },
  { name: 'system', path: system('s1'), role: 'manager', variants: MAIN },
  // The agents' facts beside the collected ones (job-4lj.79): the first "Basis and author" is opened from the keyboard
  // (focus, Enter), with the conflict mark of the backup schedule in view.
  {
    name: 'system-agent-facts',
    path: system('s1'),
    role: 'manager',
    variants: ['light', 'dark', 'small', 'scale', 'forced', 'pl', 'pl-dark'],
    steps: async (page) => {
      await page.focus('[data-agent-fact] summary')
      await page.press('Enter')
      await toTop(page)
    },
    after: "document.querySelector('[data-agent-fact] details[open]') && document.querySelector('[data-fact-conflict]')",
  },
  // The conflict row in the window, for the variants whose whole page is taller than a capture (text at 200 %, a phone).
  {
    name: 'system-agent-conflict',
    path: system('s1'),
    role: 'manager',
    variants: ['small', 'scale'],
    full: false,
    keyboard: false,
    steps: (page) => page.evaluate("document.querySelector('[data-fact-conflict]').closest('tr').scrollIntoView({ block: 'start' })"),
  },
  // A value that somebody other than the first reporter sent, with its sender.
  { name: 'system-other-sender', path: (context) => `${system('s1')(context)}?host=${context.state.hosts.h1}`, role: 'manager', variants: ['light', 'dark', 'small', 'scale', 'pl', 'forced'], ready: "document.querySelector('[data-sender]')" },
  { name: 'system-history', path: (context) => `${system('s1')(context)}?history=1&include_gone=1`, role: 'manager', variants: STATE },
  { name: 'system-unnamed', path: system('s3'), role: 'manager', variants: STATE },
  { name: 'system-unassigned', path: system('unassigned'), role: 'manager', variants: ONE },
  { name: 'system-missing', path: '/knowledge/11111111-2222-4333-8444-555555555555', role: 'manager', variants: ONE },
  // ---- clusters and cloud accounts (job-iwj4.12) ----
  { name: 'records', path: '/knowledge/records', role: 'manager', variants: TARGETS },
  { name: 'records-filtered', path: (context) => `/knowledge/records?kind=cluster&provider=aws&system=${context.state.systems.shop}`, role: 'manager', variants: STATE },
  { name: 'records-operator', path: '/knowledge/records', role: 'operatorB', variants: STATE },
  { name: 'records-empty', path: '/knowledge/records', role: 'newcomer', variants: STATE },
  { name: 'cluster', path: placed('cluster'), role: 'manager', variants: TARGETS },
  {
    name: 'cluster-sources',
    path: placed('cluster'),
    role: 'manager',
    variants: ['light', 'small', 'narrow', 'pl', 'scale'],
    steps: async (page) => {
      await page.focus('[data-record-way] summary')
      await page.press('Enter')
    },
    after: "document.querySelector('[data-record-way] details[open]')",
  },
  // The operator of station B reads one of the cluster's two systems: the other system and the other contexts are counted.
  { name: 'cluster-operator', path: placed('cluster'), role: 'operatorB', variants: STATE },
  { name: 'cluster-unconfirmed', path: placed('unconfirmed'), role: 'manager', variants: STATE },
  { name: 'cloud-account', path: placed('account'), role: 'manager', variants: MAIN },
  { name: 'record-missing', path: '/knowledge/records/11111111-2222-4333-8444-555555555555', role: 'manager', variants: ONE },
  { name: 'system-targets', path: (context) => `${system('shop')(context)}?record=${context.state.records.cluster}`, role: 'manager', variants: TARGETS, ready: "document.querySelector('[data-family]')", steps: toTop },
  { name: 'system-account', path: (context) => `${system('shop')(context)}?record=${context.state.records.account}`, role: 'manager', variants: STATE, ready: "document.querySelector('[data-family]')", steps: toTop },
  { name: 'system-targets-operator', path: system('billing'), role: 'operatorB', variants: [...STATE, 'pl'], ready: "document.querySelector('[data-family]')", steps: toTop },
  { name: 'document', path: documentOf('s1'), role: 'manager', variants: MAIN },
  { name: 'document-version', path: documentOf('s1', '/versions/2'), role: 'manager', variants: MAIN },
  { name: 'document-version-first', path: documentOf('s1', '/versions/1'), role: 'manager', variants: ONE },
  { name: 'document-version-missing', path: documentOf('s1', '/versions/99'), role: 'manager', variants: ONE },

  // ---- synchronisation flags ----
  { name: 'flags', path: '/flags', role: 'manager', variants: MAIN },
  { name: 'flags-filtered', path: '/flags?kind=chain_break', role: 'manager', variants: STATE },
  // An operator reads the flags raised by their own uploads (job-vd6).
  { name: 'flags-operator', path: '/flags', role: 'operatorA', variants: STATE },
  { name: 'flags-empty', path: '/flags', role: 'newcomer', variants: ONE },
  { name: 'flags-oldest', path: '/flags?sort=created_at&order=asc&limit=25', role: 'manager', variants: ONE },

  // ---- administration ----
  { name: 'users', path: '/admin/users', role: 'admin', variants: MAIN },
  { name: 'users-filtered', path: '/admin/users?state=pending&sort=created', role: 'admin', variants: STATE },
  { name: 'users-no-match', path: '/admin/users?q=nobody-here', role: 'admin', variants: ONE },
  { name: 'users-refused', path: '/admin/users', role: 'manager', variants: STATE },
  {
    name: 'users-new',
    path: '/admin/users',
    role: 'admin',
    variants: MAIN,
    async steps(page) {
      await page.click('[data-action="new-user"]')
      await page.waitFor(`document.activeElement?.id === 'new-user-email'`, 'the form of a new user')
    },
  },
  {
    name: 'users-new-invalid',
    path: '/admin/users',
    role: 'admin',
    variants: STATE,
    async steps(page) {
      await page.click('[data-action="new-user"]')
      await page.fill('#new-user-email', 'not-an-address')
      await page.click('#new-user input[name="roles"][value="operator"]')
      await page.click('[data-form="new-user"] button[type="submit"]')
      await page.waitFor(`document.querySelector('#new-user-email-error')`, 'the message under the field')
    },
  },
  { name: 'user', path: user('operatorA'), role: 'admin', variants: MAIN },
  // The first administrator is made by the migration step, so the preview's state has no identifier for it.
  { name: 'user-self', path: async (context) => `/admin/users/${encodeURIComponent((await context.api('admin', '/api/me')).id)}`, role: 'admin', variants: STATE },
  { name: 'user-banned', path: user('banned'), role: 'admin', variants: STATE },
  { name: 'user-pending', path: user('noSecondFactor'), role: 'admin', variants: ONE },
  { name: 'user-missing', path: '/admin/users/no-such-user', role: 'admin', variants: ONE },
  {
    name: 'user-roles-none',
    path: user('operatorA'),
    role: 'admin',
    variants: ONE,
    async steps(page) {
      await page.click('[data-form="roles"] input[value="operator"]')
      await page.click('[data-form="roles"] button[type="submit"]')
      await page.waitFor(`document.querySelector('[data-form="roles"] .field-error')`, 'the message of the roles')
    },
  },
  // A change the server did not answer: it may have been made, so the page says so and offers to read the current state.
  {
    name: 'users-new-unanswered',
    path: '/admin/users',
    role: 'admin',
    variants: STATE,
    allow: ['Failed to load resource', 'net::ERR'],
    async steps(page) {
      // Only now: the list of the page comes from the same address.
      await page.block(['*/api/admin/users'])
      await page.click('[data-action="new-user"]')
      await page.fill('#new-user-email', 'preview-new-user@example.invalid')
      await page.click('[data-form="new-user"] button[type="submit"]')
      await page.waitFor(`document.querySelector('[data-failure][data-kind="unanswered"]')`, 'the notice')
    },
  },
  {
    name: 'user-invite-unanswered',
    path: user('operatorB'),
    role: 'admin',
    variants: STATE,
    block: ['*/invitation'],
    allow: ['Failed to load resource', 'net::ERR'],
    async steps(page) {
      await page.click('[data-action="invite"]')
      await page.waitFor(dialogOpen, 'the question')
      await page.click('dialog[open] button[value="confirm"]')
      await page.waitFor(`document.querySelector('[data-failure][data-kind="unanswered"]')`, 'the notice')
      await page.evaluate("document.querySelector('[data-failure]').scrollIntoView({ block: 'center' })")
    },
  },
  {
    name: 'user-confirm-delete',
    path: user('operatorB'),
    role: 'admin',
    variants: ['light', 'dark', 'small', 'forced', 'pl'],
    full: false,
    keyboard: false,
    async steps(page) {
      await page.click('[data-action="delete"]')
      await page.waitFor(dialogOpen, 'the question')
    },
  },
  { name: 'devices', path: '/admin/devices', role: 'admin', variants: MAIN },
  { name: 'devices-manager', path: '/admin/devices', role: 'manager', variants: ONE },
  { name: 'devices-filtered', path: '/admin/devices?state=revoked', role: 'admin', variants: STATE },
  // A search by a reported host: the filter matches the host and account a core reported, not only its name.
  { name: 'devices-reported', path: '/admin/devices?q=example.test', role: 'admin', variants: [...MAIN, 'pl-dark'] },
  { name: 'devices-refused', path: '/admin/devices', role: 'operatorA', variants: ONE },
  // Ordered by user: the two revoked devices of the deleted user come last, together, with the stored identifier.
  { name: 'devices-by-user', path: '/admin/devices?sort=user', role: 'admin', variants: ['light', 'dark', 'pl', 'pl-dark', 'small', 'scale'] },
  {
    name: 'devices-confirm',
    path: '/admin/devices',
    role: 'admin',
    variants: ['light', 'dark', 'small'],
    full: false,
    keyboard: false,
    async steps(page) {
      await page.click('[data-action="revoke-device"]')
      await page.waitFor(dialogOpen, 'the question')
    },
  },
  // A user's cores and application keys as a manager opens them from the list of devices (the user's page is the administrator's).
  { name: 'devices-owner', path: owner('operatorA'), role: 'manager', variants: [...MAIN, 'pl-dark'] },
  { name: 'devices-owner-admin', path: owner('operatorA'), role: 'admin', variants: ONE },
  { name: 'devices-owner-missing', path: '/admin/devices/user/no-such-user', role: 'manager', variants: ONE },
  {
    name: 'window-key-confirm',
    path: owner('operatorA'),
    role: 'manager',
    variants: ['light', 'dark', 'small', 'pl'],
    full: false,
    keyboard: false,
    async steps(page) {
      await page.click('[data-action="revoke-window-key"]')
      await page.waitFor(dialogOpen, 'the question')
    },
  },
  { name: 'settings', path: '/admin/settings', role: 'manager', variants: MAIN },
  {
    name: 'settings-invalid',
    path: '/admin/settings',
    role: 'manager',
    variants: STATE,
    async steps(page) {
      await page.waitFor(`document.querySelector('#ticket-amount')`, 'the form')
      await page.fill('#ticket-amount', '45')
      await page.choose('#ticket-unit', 'days')
      await page.click('[data-form="ticket-lifetime"] button[type="submit"]')
      await page.waitFor(`document.querySelector('#ticket-error')`, 'the message under the field')
    },
  },
  {
    name: 'settings-saved',
    path: '/admin/settings',
    role: 'manager',
    variants: ['light', 'pl'],
    async steps(page) {
      // Saves the value the server already has: the shot shows the confirmation without changing the preview.
      await page.waitFor(`document.querySelector('#ticket-amount')`, 'the form')
      await page.click('[data-form="ticket-lifetime"] button[type="submit"]')
      await page.waitFor(`document.querySelector('[data-done]')`, 'the confirmation')
    },
  },
  { name: 'settings-refused', path: '/admin/settings', role: 'operatorA', variants: ONE },
  // Last: each of these makes or resets an account of the preview, which the shots of the lists above should not show.
  {
    name: 'users-invitation',
    path: '/admin/users',
    role: 'admin',
    variants: ['light', 'dark', 'small', 'pl'],
    async steps(page) {
      await page.click('[data-action="new-user"]')
      await page.fill('#new-user-email', `preview-new-${Date.now()}@example.test`)
      await page.fill('#new-user-name', 'Preview Newcomer')
      await page.click('[data-form="new-user"] button[type="submit"]')
      await page.waitFor(`document.querySelector('[data-invitation]')`, 'the invitation')
    },
  },
  // ---- an address that is no page ----
  { name: 'error-missing', path: '/no-such-page', role: null, variants: MAIN, allow: ['404'] },
  { name: 'error-missing-signed-in', path: '/no-such-page', role: 'manager', variants: ONE, allow: ['404'] },
  {
    name: 'user-invitation',
    path: user('invited'),
    role: 'admin',
    variants: ONE,
    async steps(page) {
      await page.click('[data-action="invite"]')
      await page.waitFor(dialogOpen, 'the question')
      await page.click('dialog[open] button[value="confirm"]')
      await page.waitFor(`document.querySelector('[data-invitation]')`, 'the invitation')
    },
  },
  // The language of the pages, chosen in the account panel: Polish stored over an English browser, the page switched
  // without a reload. The second shot goes back to "Automatic", so the account is left as the shots above expect it.
  ...['pl', 'auto'].map((language) => ({
    name: `shell-language-${language}`,
    path: '/incidents',
    role: 'lead',
    variants: language === 'pl' ? ['light', 'dark'] : ONE,
    full: false,
    keyboard: false,
    async steps(page) {
      await page.click('.account-toggle')
      await page.click(`input[name="language"][data-language="${language}"]`)
      await page.click('[data-action="language-save"]')
      await page.waitFor(`document.documentElement.lang === '${language === 'pl' ? 'pl' : 'en'}' && !document.querySelector('[data-action="language-save"]').disabled`, 'the page in the chosen language')
    },
  })),
]
