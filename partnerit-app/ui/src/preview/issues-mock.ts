// PREVIEW-ONLY: the issue databases (src/issues-api.ts; crates/services/src/issues.rs), answered with fake data, and the
// scenario that shows the Issues view.
//
// Query parameters (with the others of preview/main.ts):
//   view=issues           the Issues view
//   issues=empty|fail|failed|cut|many|loading|old   no issue anywhere; nothing can be read; the database of Billing cannot
//                         be read; more issues than one answer holds; a long list; still reading; a core without issues
//   issuelook=overview|tree|ready|open|all          the look
//   issuefilter=<key>:<value>,...                   filters set (target:shop, host:web01, state, type, priority, text)
//   issuesel=<id>         the issue shown (e.g. shop-12)
//   issuemarkup=0         its description without the sentence that shows markup stays text (the README's picture)
//   issuedialog=new|new-errors|new-kept|new-secret|edit|close|close-error|close-blocked|inside|give
import { nextTick } from 'vue'
import { emit } from './emit'
import * as K from './kb-fixtures'
import { issues, NO_FILTER, selectIssue, type IssuesView } from '../issues'
import type { Actor, Counts, DbInfo, DepRef, IssueDetail, IssueQuery, IssueRow, TargetRef } from '../issues-api'
import { showView } from '../panels'
import { pressInRowMenu } from '../selftest-menu'

const SHOP: DbInfo = { target: { kind: 'system', id: K.SHOP }, prefix: 'shop', system: { id: K.SHOP, name: 'Shop', prefix: 'shop' }, group: null }
const BILLING: DbInfo = { target: { kind: 'system', id: K.BILLING }, prefix: 'bill', system: { id: K.BILLING, name: 'Billing', prefix: 'bill' }, group: null }
const TWIN: DbInfo = { target: { kind: 'system', id: K.TWIN }, prefix: 'shop', system: { id: K.TWIN, name: 'Shop', prefix: 'shop' }, group: null }
const RETAIL: DbInfo = { target: { kind: 'group', id: 'retail' }, prefix: 'retail', system: null, group: 'retail' }
const GENERAL: DbInfo = { target: { kind: 'general', id: null }, prefix: 'general', system: null, group: null }
const ALICE: Actor = { name: 'alice', kind: 'person', cli: null, conversation: null }
const CLAUDE: Actor = { name: 'claude:conv-demo-0001', kind: 'agent', cli: 'claude', conversation: 'conv-demo-0001' }
const CODEX: Actor = { name: 'codex:conv-demo-0031', kind: 'agent', cli: 'codex', conversation: 'conv-demo-0031' }
const ago = (h: number) => new Date(Date.now() - h * 3600_000).toISOString()

const host = (id: string, name: string) => ({ short_id: id.slice(0, 8), host_id: id, name })
const WEB01 = host(K.WEB01, 'web01.example.test')
const DB01 = host(K.DB01, 'db01.example.test')
const PAY01 = host(K.PAY01, 'pay01.example.test')

type Seed = Partial<IssueDetail> & { db: DbInfo; id: string; title: string }
const seeds: Seed[] = [
  { db: SHOP, id: 'shop-12', title: 'The certificate of shop.example.test expires in nine days', priority: 0, issue_type: 'bug', host: WEB01, created_by: CLAUDE, created_at: ago(5), comment_count: 2,
    description: 'nginx on web01 serves a certificate that is valid until ' + ago(-9 * 24).slice(0, 10) + '.\nThe renewal timer has been off since the move to the new load balancer.\n\nWhere: /etc/nginx/conf.d/shop.conf, systemctl status certbot.timer\n\n<b>Not markup</b>: [a link](https://example.test/) and ![a picture](x.png) stay text.',
    acceptance: 'The new certificate is served on 443 and the timer runs again.',
    comments: [
      { id: 'c1', author: CLAUDE, text: 'certbot renew --dry-run fails: the challenge directory is not served by the new load balancer.', created_at: ago(4) },
      { id: 'c2', author: ALICE, text: 'The load balancer is ours. I will add the location for the challenge.', created_at: ago(2) },
    ] },
  { db: SHOP, id: 'shop-3', title: 'Move the shop to PostgreSQL 18', priority: 1, issue_type: 'epic', created_by: ALICE, created_at: ago(700), status: 'in_progress', assignee: ALICE, description: 'One weekend in January. The steps are the issues inside.' },
  { db: SHOP, id: 'shop-3.1', title: 'Test the backup of db01 on an empty server', parent: 'shop-3', priority: 1, host: DB01, created_by: ALICE, created_at: ago(690), status: 'in_progress', assignee: CLAUDE },
  { db: SHOP, id: 'shop-3.2', title: 'Upgrade the replica first and compare the query plans of the twenty slowest reports with the ones of the primary, because the planner changed', parent: 'shop-3', priority: 2, host: DB01, created_by: ALICE, created_at: ago(680), blocked_by: ['shop-3.1'] },
  { db: SHOP, id: 'shop-3.3', title: 'Switch the primary', parent: 'shop-3', priority: 2, host: DB01, created_by: ALICE, created_at: ago(670), blocked_by: ['shop-3.2', 'shop-12', 'shop-9'] },
  { db: SHOP, id: 'shop-9', title: 'Write down who may restart the queue workers', priority: 3, created_by: CODEX, created_at: ago(90) },
  { db: SHOP, id: 'shop-14', title: 'Log rotation does not compress the old files', priority: 3, issue_type: 'chore', host: WEB01, created_by: CLAUDE, created_at: ago(30) },
  { db: SHOP, id: 'shop-7', title: 'Order a bigger disk for db01', priority: 2, host: DB01, created_by: ALICE, created_at: ago(400), status: 'deferred' },
  { db: SHOP, id: 'shop-5', title: 'Turn off the old image server', priority: 2, created_by: ALICE, created_at: ago(500), status: 'closed', closed_at: ago(300), close_reason: 'The last two links were moved to the new one, then the machine was switched off.' },
  { db: BILLING, id: 'bill-4', title: 'Invoices are sent twice when the mail server is slow', priority: 1, issue_type: 'bug', host: PAY01, created_by: ALICE, created_at: ago(50) },
  { db: BILLING, id: 'bill-6', title: 'Check why web01 opens a connection to pay01 every minute', priority: 2, host: WEB01, created_by: CLAUDE, created_at: ago(20) },
  { db: BILLING, id: 'bill-2', title: 'Renew the contract with the payment provider', priority: 2, created_by: ALICE, created_at: ago(900), status: 'closed', closed_at: ago(800), close_reason: 'Renewed until the end of 2027.' },
  { db: RETAIL, id: 'retail-1', title: 'One maintenance window for every system of the group', priority: 2, created_by: ALICE, created_at: ago(200) },
  { db: GENERAL, id: 'general-2', title: 'Find out what runs on the host without a name', priority: 4, created_by: CLAUDE, created_at: ago(300) },
]

export function issuesPreview(q: URLSearchParams) {
  const mode = q.get('issues')
  const all: Seed[] = mode === 'empty' ? [] : structuredClone(seeds)
  // kbtwin=1: the second system Shop has issues too, with the same identifiers.
  const places = [SHOP, BILLING, ...(q.get('kbtwin') ? [TWIN] : []), RETAIL, GENERAL]
  if (q.get('kbtwin')) all.push({ db: TWIN, id: 'shop-12', title: 'Try the new certificate on the test host', priority: 1, created_by: ALICE, created_at: ago(3) })
  if (mode === 'many') for (let i = 0; i < 400; i++) all.push({ db: i % 3 ? SHOP : BILLING, id: `${i % 3 ? 'shop' : 'bill'}-${100 + i}`, title: `Check the finding number ${i + 1} of the last security scan`, priority: 2 + (i % 3), created_by: i % 2 ? CLAUDE : ALICE, created_at: ago(i) })
  if (q.get('issuemarkup') === '0') for (const s of all) s.description = s.description?.replace(/\n\n<b>Not markup<\/b>.*$/, '') ?? null
  let revision = 1
  let comments = 10

  const same = (a: TargetRef, b: TargetRef) => a.kind === b.kind && a.id === b.id
  const inDb = (s: Seed) => all.filter((x) => same(x.db.target, s.db.target))
  function row(s: Seed): IssueRow {
    const status = s.status ?? 'open'
    const open = (id: string) => inDb(s).some((x) => x.id === id && x.status !== 'closed')
    const blocked_by = (s.blocked_by ?? []).filter(open)
    return {
      target: s.db.target, db: s.db, id: s.id, title: s.title, issue_type: s.issue_type ?? 'task', priority: s.priority ?? 2, status, host: s.host ?? null, labels: s.host ? [`host:${s.host.short_id}`] : [],
      created_by: s.created_by ?? null, assignee: s.assignee ?? null, created_at: s.created_at ?? ago(1), updated_at: s.updated_at ?? s.comments?.at(-1)?.created_at ?? s.created_at ?? ago(1), closed_at: s.closed_at ?? null,
      parent: s.parent ?? null, depends_on: [...(s.parent ? [{ id: s.parent, kind: 'parent-child' }] : []), ...(s.blocked_by ?? []).map((id) => ({ id, kind: 'blocks' }))],
      blocked_by, blocked: status !== 'closed' && blocked_by.length > 0, ready: status === 'open' && !blocked_by.length && s.issue_type !== 'epic',
      dependent_count: inDb(s).filter((x) => x.blocked_by?.includes(s.id)).length, comment_count: s.comments?.length ?? 0,
    }
  }
  const dep = (s: Seed, id: string, kind: string): DepRef[] => inDb(s).filter((x) => x.id === id).map((x) => ({ id: x.id, title: x.title, status: x.status ?? 'open', priority: x.priority ?? 2, issue_type: x.issue_type ?? 'task', kind }))
  const detail = (s: Seed): IssueDetail => ({
    ...row(s), description: s.description ?? null, notes: s.notes ?? null, design: s.design ?? null, acceptance: s.acceptance ?? null, close_reason: s.close_reason ?? null, comments: s.comments ?? [], redacted: false,
    dependencies: [...(s.parent ? dep(s, s.parent, 'parent-child') : []), ...(s.blocked_by ?? []).flatMap((id) => dep(s, id, 'blocks'))],
    dependents: inDb(s).flatMap((x) => [...(x.parent === s.id ? dep(s, x.id, 'parent-child') : []), ...(x.blocked_by?.includes(s.id) ? dep(s, x.id, 'blocks') : [])]),
  })
  function counts(rows: IssueRow[]): Counts {
    const by_status: Record<string, number> = {}
    for (const r of rows) by_status[r.status] = (by_status[r.status] ?? 0) + 1
    const open = rows.filter((r) => r.status !== 'closed')
    return { total: rows.length, open: open.length, ready: rows.filter((r) => r.ready).length, blocked: open.filter((r) => r.blocked).length, closed: rows.length - open.length, by_status }
  }
  const fail = (code: string, data?: Record<string, unknown>): never => {
    throw { code, data }
  }
  const changed = () => void emit('issues_changed', { revision: ++revision })

  function list(a: IssueQuery) {
    const dbs = places.filter((d) => !(mode === 'failed' && d === BILLING))
    const rows = all.map(row).filter((r) => dbs.some((d) => same(d.target, r.target)))
    const status = a.status ?? 'open'
    const hit = rows
      .filter((r) => (status === 'all' ? true : status === 'ready' ? r.ready : status === 'blocked' ? r.blocked : status === 'closed' ? r.status === 'closed' : r.status !== 'closed'))
      .filter((r) => (!a.target || same(a.target, r.target)) && (!a.host || r.host?.host_id === a.host || r.host?.short_id === a.host))
      .filter((r) => !a.text || `${r.id} ${r.title}`.toLowerCase().includes(a.text.toLowerCase()))
      .sort((x, y) => x.priority - y.priority || y.updated_at.localeCompare(x.updated_at))
    const limit = mode === 'cut' && !a.target && !a.host && !a.text ? 8 : (a.limit ?? 500)
    const read = a.target ? dbs.filter((d) => same(d.target, a.target!)) : dbs
    return {
      issues: hit.slice(0, limit), total: hit.length, limit, cut: hit.length > limit, counts: counts(rows),
      databases: read.map((db) => ({ db, counts: counts(rows.filter((r) => same(r.target, db.target))) })),
      failed: mode === 'failed' && (!a.target || same(a.target, BILLING.target)) ? [{ db: BILLING, error: { code: 'issue_busy', data: null } }] : [],
      revision,
    }
  }

  function handle(cmd: string, a: Record<string, unknown>): { value: unknown } | undefined {
    if (!/^issues?_/.test(cmd)) return undefined
    if (mode === 'old') fail('unknown_command')
    if (mode === 'fail') fail('issues_unavailable', { detail: 'the program bd is missing' })
    const find = () => all.find((s) => s.id === a.id && same(s.db.target, a.target as TargetRef)) ?? (fail('issue_not_found') as never)
    const done = (s: Seed) => {
      s.updated_at = new Date().toISOString()
      changed()
      return { value: detail(s) }
    }
    switch (cmd) {
      case 'issues_list':
        return { value: mode === 'loading' ? new Promise(() => {}) : list(a as IssueQuery) }
      case 'issue_show':
        return { value: detail(find()) }
      case 'issue_create': {
        if (String(a.description ?? '').includes('FAKE-SECRET')) fail('issue_secret_refused', { field: 'description', rule: 'text.secret.password', hits: [] })
        const db = places.find((d) => same(d.target, a.target as TargetRef)) ?? GENERAL
        const h = [WEB01, DB01, PAY01].find((x) => x.host_id === a.host) ?? null
        const s: Seed = { db, id: `${db.prefix}-${20 + all.length}`, title: String(a.title), description: (a.description as string) ?? null, issue_type: String(a.issueType ?? 'task'), priority: Number(a.priority ?? 2), host: h, parent: (a.parent as string) ?? null, created_by: ALICE, created_at: new Date().toISOString() }
        all.push(s)
        return done(s)
      }
      case 'issue_update': {
        const s = find()
        if (a.title !== undefined) s.title = String(a.title)
        if (a.description !== undefined) s.description = String(a.description)
        if (a.issueType !== undefined) s.issue_type = String(a.issueType)
        if (a.priority !== undefined) s.priority = Number(a.priority)
        if (a.status !== undefined) s.status = String(a.status)
        if (a.host !== undefined) s.host = [WEB01, DB01, PAY01].find((x) => x.host_id === a.host) ?? null
        return done(s)
      }
      case 'issue_comment': {
        const s = find()
        s.comments = [...(s.comments ?? []), { id: `c${++comments}`, author: ALICE, text: String(a.text), created_at: new Date().toISOString() }]
        return done(s)
      }
      case 'issue_close': {
        const s = find()
        if (row(s).blocked) fail('issue_failed', { detail: 'cannot close blocked issue', reason: 'issue_blocked' })
        Object.assign(s, { status: 'closed', closed_at: new Date().toISOString(), close_reason: String(a.reason) })
        return done(s)
      }
      case 'issue_reopen': {
        const s = find()
        Object.assign(s, { status: 'open', closed_at: null, close_reason: null })
        return done(s)
      }
    }
    return undefined
  }

  const until = async (ok: () => unknown) => {
    for (let i = 0; i < 100 && !ok(); i++) await new Promise((r) => setTimeout(r, 30))
  }
  const el = <E extends HTMLElement = HTMLElement>(testid: string) => document.querySelector<E>(`[data-testid=${testid}]`)
  const type = async (testid: string, v: string) => {
    const i = el<HTMLInputElement>(testid)
    if (!i) return
    i.value = v
    i.dispatchEvent(new Event(i.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }))
    await nextTick()
  }

  async function scenario(): Promise<void> {
    if (q.get('view') !== 'issues') return
    showView('issues')
    if (mode === 'loading') return
    await until(() => issues.loaded || issues.problem)
    const look = q.get('issuelook')
    if (look) issues.view = look as IssuesView
    const filter = { ...NO_FILTER } as Record<string, string>
    for (const part of (q.get('issuefilter') ?? '').split(',').filter(Boolean)) {
      const [k, v] = part.split(':') as [string, string]
      filter[k] = k === 'target' ? ({ shop: `system:${K.SHOP}`, billing: `system:${K.BILLING}` }[v] ?? v) : k === 'host' ? ({ web01: K.WEB01, db01: K.DB01 }[v] ?? v) : v
    }
    issues.filter = filter as typeof NO_FILTER
    const sel = all.find((s) => s.id === q.get('issuesel'))
    if (sel) {
      selectIssue({ target: sel.db.target, id: sel.id })
      await until(() => el('issue-facts'))
    }
    await until(() => !issues.loading)
    const dialog = q.get('issuedialog')
    if (!dialog) return
    if (dialog.startsWith('new')) {
      el('issue-new')?.click()
      await until(() => el('issue-form'))
      if (dialog === 'new-errors') el('issue-form-save')?.click()
      if (dialog === 'new-kept') {
        await type('issue-form-title', 'The backup of pay01 takes longer every night')
        el('issue-form-cancel')?.click()
        await until(() => !el('issue-form'))
        el('issue-new')?.click()
        await until(() => el('issue-form'))
      }
      if (dialog === 'new-secret') {
        await type('issue-form-title', 'The login of the report user is refused')
        await type('issue-form-target', `system:${K.BILLING}`)
        await type('issue-form-description', 'It worked with FAKE-SECRET-not-real yesterday.')
        el('issue-form-save')?.click()
        await until(() => el('issue-form-description-error'))
      }
    }
    if (dialog === 'edit') el('issue-edit')?.click()
    if (dialog === 'inside') pressInRowMenu(el('issue-detail'), 'issue-add-inside')
    if (dialog === 'give') {
      el('issue-give')?.click()
      await until(() => el('agent-start'))
      await new Promise((r) => setTimeout(r, 200))
    }
    if (dialog.startsWith('close')) {
      el('issue-close-open')?.click()
      await until(() => el('issue-closing'))
      if (dialog === 'close-error') el('issue-closing-ok')?.click()
      if (dialog === 'close-blocked') {
        await type('issue-close-reason-input', 'Done.')
        el('issue-closing-ok')?.click()
        await until(() => el('issue-closing-problem'))
      }
    }
    await nextTick()
  }

  ;(window as unknown as { __issuesPreview: unknown }).__issuesPreview = { changed }
  return { handle, scenario }
}
