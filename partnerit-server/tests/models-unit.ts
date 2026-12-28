// Unit checks of the read-model folding that need no server or database: the Beads fold (events, a delete, a stale event,
// a full export that replaces the copy, an incomplete export), the incident fold, the audit fold and chain state, and
// the parsing of the manager API's query strings. Run by tests/e2e.sh as `npx tsx tests/models-unit.ts`; prints one
// PASS/FAIL line per assertion and exits 1 when any failed. All names are visibly fake.
import { foldAudit, chainState } from '../server/lib/models/audit'
import { applyEvent, applyExport, completeExport, eventOf, newIssue, systemOf, type DatabaseState } from '../server/lib/models/beads'
import { foldIncident, incidentContext, type IncidentRow } from '../server/lib/models/incidents'
import type { ModelItem } from '../server/lib/models/util'
import { ParamError, integer, listParams, oneOf, time, known } from '../server/lib/manager/params'
import { fingerprintsOf } from '../server/lib/models/registry'
import { BadRequest, parseLookup } from '../server/lib/registry'
import { AUDIT_KINDS } from '../app/utils/kinds'
import en from '../i18n/locales/en.json'
import pl from '../i18n/locales/pl.json'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`)
  if (!ok) fails++
}

let nextId = 1
const item = (stream: string, number: number, kind: string | null, subject: string | null, payload: Record<string, unknown> | null, extra: Partial<ModelItem> = {}): ModelItem => ({
  id: nextId++, deviceId: 'dev-fake-1', userId: 'user-fake-1', stream, number, sha256: 'a'.repeat(64), receivedAt: new Date('2026-12-01T10:00:00Z'),
  kind, subject, object: null, payload, rejectedRule: null, ...extra,
})

// ---- Beads ----
const empty = (): DatabaseState => ({ lastSeq: null, lastExportId: null, issues: new Map(), replaced: false, touched: new Set() })
const event = (seq: number, op: string, issueId: string, issue?: Record<string, unknown>) =>
  eventOf({ seq, ts: `2026-12-01T10:00:0${seq}Z`, op, issue_id: issueId, actor: 'user-fake-1', record: issue ? { issue } : {} })

const db = empty()
applyEvent(db, event(1, 'create', 'fk-1', { id: 'fk-1', title: 'First', status: 'open', priority: 2, issue_type: 'task', labels: ['a'], created_at: '2026-12-01T10:00:01Z', updated_at: '2026-12-01T10:00:01Z' }))
applyEvent(db, event(2, 'update', 'fk-1', { status: 'in_progress', assignee: 'ann' }))
check(db.issues.get('fk-1')?.title === 'First' && db.issues.get('fk-1')?.status === 'in_progress' && db.issues.get('fk-1')?.assignee === 'ann',
  'an update event merges only the fields it carries', JSON.stringify(db.issues.get('fk-1')))
check(db.issues.get('fk-1')?.updatedAt?.toISOString() === '2026-12-01T10:00:02.000Z', 'an event without updated_at moves the update time to the event time')
applyEvent(db, event(2, 'update', 'fk-1', { status: 'closed' }))
check(db.issues.get('fk-1')?.status === 'in_progress' && db.lastSeq === 2, 'an event at or below the journal position is ignored (a stale repeat)')
applyEvent(db, event(3, 'close', 'fk-1', { status: 'closed', closed_at: '2026-12-01T10:00:03Z' }))
check(db.issues.get('fk-1')?.status === 'closed' && db.issues.get('fk-1')?.closedAt?.toISOString() === '2026-12-01T10:00:03.000Z', 'a close event sets status and closing time')
applyEvent(db, event(4, 'delete', 'fk-1'))
check(db.issues.get('fk-1')?.deleted === true && db.issues.get('fk-1')?.title === 'First', 'a delete event marks the issue deleted and keeps what is known')
applyEvent(db, event(5, 'update', 'fk-1', { status: 'open' }))
check(db.issues.get('fk-1')?.deleted === false, 'a later event revives a deleted issue')
applyEvent(db, event(6, 'comment', 'fk-2'))
check(db.issues.get('fk-2')?.title === null && db.touched.has('fk-2'), 'an event whose body the application withheld leaves an issue with its identity only')
applyEvent(db, eventOf({ seq: 7, op: 'update' }))
check(db.issues.size === 2, 'an event without an issue id is ignored')

// A full export after lost continuity replaces everything the events said.
const parts = [
  { part: 2, issues: [{ id: 'fk-4', title: 'Fourth', status: 'open', priority: 1 }] },
  { part: 1, issues: [{ id: 'fk-3', title: 'Third', status: 'open', priority: 3, labels: ['x', 'y'] }, { id: 'fk-5', withheld: { reason: 'secret', rule: 'private_key_block' } }] },
]
check(completeExport(parts, 3) === null && completeExport(parts.slice(0, 1), 2) === null && completeExport(parts, null) === null, 'an export is used only when every part up to the end\'s count is present')
const lines = completeExport(parts, 2)
check(lines?.length === 3, 'the parts of a complete export are joined in the order of their part numbers')
applyExport(db, 'exp-9', lines!, 2)
check(db.replaced && [...db.issues.keys()].sort().join() === 'fk-3,fk-4,fk-5' && db.lastSeq === 2 && db.lastExportId === 'exp-9', 'a complete export replaces the issues and sets the journal position to its resume number')
check(db.issues.get('fk-3')?.labels.join() === 'x,y' && db.issues.get('fk-5')?.title === null, 'the export keeps labels, and a withheld issue only its identity')
applyEvent(db, event(2, 'update', 'fk-3', { title: 'Stale' }))
check(db.issues.get('fk-3')?.title === 'Third', 'an event at the export position is not applied again')
applyEvent(db, event(3, 'update', 'fk-3', { title: 'Third, renamed' }))
check(db.issues.get('fk-3')?.title === 'Third, renamed', 'events after the export are applied')
check(systemOf('system:11111111-1111-4111-8111-111111111111') === '11111111-1111-4111-8111-111111111111' && systemOf('general') === null && systemOf('area:x') === null, 'the system of a database comes from its identifier')
check(newIssue('x').labels.length === 0, 'a new issue has no labels')

// ---- incidents ----
const record = (extra: Record<string, unknown> = {}) => ({
  v: 1, kind: 'incident', incident_id: 'inc-fake-1', id: 'inc-fake-1', who: { user: 'user-fake-1', conversation: 'conv-1' }, where: { system: 'sys-1', host: 'host-1', session: 'sess-1' },
  detected_at: '2026-12-01T09:00:00.000Z', route: 'tool_result', rule: 'text.secret.password', secret_type: 'password', marker: '[REDACTED:password:1]',
  location: { origin: { kind: 'tool_call', tool: 'tmux_run', call_id: 'c1' }, field: 'output', line: 1, offset: 5 }, reached: { model: 'yes', host: 'no', disk: 'unknown' },
  state: { state: 'open' }, correlation: 'fake-correlation', occurrences: 3, ...extra,
})
const opened = foldIncident(undefined, item('incidents', 1, 'incident', 'inc-fake-1', record()))
check(opened?.state === 'open' && opened.rule === 'text.secret.password' && opened.systemRef === 'sys-1' && opened.reachModel === 'yes' && opened.occurrences === 3 && opened.tool === 'tmux_run',
  'an incident record gives one row with who, where, rule, route, reach and occurrences', JSON.stringify(opened))
check(!JSON.stringify(opened).includes('REDACTED') && !JSON.stringify(opened).includes('fake-correlation'), 'the marker and the correlation key are not kept')
const confirmed = foldIncident(opened ?? undefined, item('incidents', 2, 'incident_state', 'inc-fake-1', { kind: 'incident_state', incident_id: 'inc-fake-1', state: { state: 'confirmed', by: 'user-fake-2', at: '2026-12-01T09:30:00.000Z' } }))
check(confirmed?.state === 'confirmed' && confirmed.decidedBy === 'user-fake-2' && confirmed.decidedAt?.toISOString() === '2026-12-01T09:30:00.000Z' && confirmed.rule === 'text.secret.password', 'a decision sets the state, who and when, and keeps the record')
const later2 = foldIncident(confirmed ?? undefined, item('incidents', 3, 'incident_state', 'inc-fake-1', { incident_id: 'inc-fake-1', state: { state: 'dismissed', by: 'user-fake-3', at: '2026-12-01T09:40:00.000Z' } }))
check(later2?.state === 'dismissed' && later2.decidedBy === 'user-fake-3', 'the newest decision wins')
const older = foldIncident(later2 ?? undefined, item('incidents', 2, 'incident_state', 'inc-fake-1', { incident_id: 'inc-fake-1', state: { state: 'confirmed', by: 'x', at: '2026-12-01T09:30:00.000Z' } }))
check(older?.state === 'dismissed', 'a decision with a lower number does not override a newer one')
const noState = foldIncident(later2 ?? undefined, item('incidents', 4, 'incident_state', 'inc-fake-1', { incident_id: 'inc-fake-1' }))
check(noState?.state === 'dismissed', 'a state item without a state does not reopen the incident')
{
  // Decided, taken back, decided again: the last state item counts, in every order of arrival and with the record sent twice.
  const by = (state: string, at: string) => ({ incident_id: 'inc-undo', state: { state, by: 'user-fake-1', at } })
  const undo = [
    item('incidents', 20, 'incident', 'inc-undo', record()), item('incidents', 21, 'incident_state', 'inc-undo', by('dismissed', '2026-12-08T10:00:00.000Z')),
    item('incidents', 22, 'incident_state', 'inc-undo', by('open', '2026-12-08T10:01:00.000Z')), item('incidents', 23, 'incident', 'inc-undo', record()),
  ]
  const again = item('incidents', 24, 'incident_state', 'inc-undo', by('confirmed', '2026-12-08T10:02:00.000Z'))
  const orders = (list: typeof undo): Array<typeof undo> => (list.length < 2 ? [list] : list.flatMap((x, i) => orders(list.filter((_, j) => j !== i)).map((rest) => [x, ...rest])))
  const ends = (list: typeof undo) => new Set(orders(list).map((order) => {
    const row = order.reduce<IncidentRow | null>((r, x) => foldIncident(r ?? undefined, x), null)
    return `${row?.state} ${row?.decidedBy ?? null}`
  }))
  const reopened = ends(undo)
  check(reopened.size === 1 && reopened.has('open null'), 'a decision taken back leaves the incident open, in every order of arrival', [...reopened].join(', '))
  const decided = ends([...undo, again])
  check(decided.size === 1 && decided.has('confirmed user-fake-1'), 'the decision made after it counts, in every order of arrival', [...decided].join(', '))
  const repeated = ends([undo[0]!, undo[1]!, undo[3]!])
  check(repeated.size === 1 && repeated.has('dismissed user-fake-1'), 'a record sent again does not reopen a decided incident', [...repeated].join(', '))
}
const refused = foldIncident(undefined, item('incidents', 5, 'incident', 'inc-fake-2', null, { rejectedRule: 'bearer_value' }))
check(refused?.rejectedRule === 'bearer_value' && refused.rule === undefined && refused.state === 'open', 'a refused incident item is a row that says so and holds nothing else')
check(foldIncident(undefined, item('incidents', 6, 'incident_state', 'inc-fake-3', null, { rejectedRule: 'bearer_value' })) === null, 'a refused decision of an unknown incident stores nothing')
check(foldIncident(undefined, item('incidents', 7, 'incident', null, null, { rejectedRule: 'jwt_value' })) === null, 'a refused item whose identifier was dropped stores nothing')
const oldShape = foldIncident(undefined, item('incidents', 8, null, 'inc-fake-4', { incident_id: 'inc-fake-4', state: 'open' }))
check(oldShape?.state === 'open' && oldShape.rule === null, 'a payload with a plain-text state is read')
const formatOf = (value: unknown) => foldIncident(undefined, item('incidents', 10, 'incident', 'inc-fake-5', record({ format: value })))?.format
check(['valid', 'invalid', 'expired', 'unknown'].every((f) => formatOf(f) === f), 'the format of the secret is kept')
check(opened?.format === null && formatOf('a value of a later version') === null && formatOf({ valid: true }) === null, 'an incident without a format, or with one this version does not know, has null')
const judged = foldIncident(undefined, item('incidents', 11, 'incident', 'inc-fake-6', record({ format: 'invalid' })))
const judgedLater = foldIncident(judged ?? undefined, item('incidents', 12, 'incident_state', 'inc-fake-6', { incident_id: 'inc-fake-6', state: { state: 'confirmed', by: 'user-fake-2', at: '2026-12-01T09:30:00.000Z' } }))
check(judged?.state === 'open' && judgedLater?.state === 'confirmed' && judgedLater.format === 'invalid', 'the format does not change the state, and a decision keeps it')

// The context of an incident (agent_tool, subject, excerpt): bad optional fields are left out, the incident stays.
const EXC = { text: '# notes\nFIRST=ghp_[REDACTED:github-token:1]\nend\n', marker: { start: 18, end: 43 }, first_line: 1, cut_start: false, cut_end: false }
const ctxOf = (extra: Record<string, unknown>) => foldIncident(undefined, item('incidents', 30, 'incident', 'inc-ctx', record(extra)))
const full = ctxOf({ agent_tool: 'Read', subject: { kind: 'file', text: '/w/notes.txt' }, excerpt: EXC })
check(EXC.text.slice(EXC.marker.start, EXC.marker.end) === '[REDACTED:github-token:1]', 'the fixture marker selects the placeholder')
check(JSON.stringify(full?.context) === JSON.stringify({ agent_tool: 'Read', subject: { kind: 'file', text: '/w/notes.txt' }, excerpt: EXC }), 'agent_tool, subject and excerpt are folded', JSON.stringify(full?.context))
check(ctxOf({})?.context === null, 'an incident without the fields (recorded before them) has no context')
check(JSON.stringify(ctxOf({ excerpt_missing: 'no_range' })?.context) === '{"excerpt_missing":"no_range"}' && ctxOf({ excerpt_missing: 'from-a-later-version' })?.context?.excerpt_missing === 'from-a-later-version', 'the reason for a missing excerpt is kept, an unknown one too')
const CONSENT = { by: 'user-fake', at: '2026-12-08T10:00:00.000Z' }
// A blocked message that a person allowed: the application sends the record again, whole, with the value at the model.
const blocked = foldIncident(undefined, item('incidents', 33, 'incident', 'inc-prompt', record({ route: 'user_prompt', reached: { model: 'no', host: 'no', disk: 'unknown' } })))
const allowed = foldIncident(blocked ?? undefined, item('incidents', 34, 'incident', 'inc-prompt', record({ route: 'user_prompt', reached: { model: 'yes', host: 'no', disk: 'unknown' }, sent_with_consent: CONSENT })))
check(blocked?.context === null && allowed?.reachModel === 'yes' && JSON.stringify(allowed.context) === JSON.stringify({ sent_with_consent: CONSENT }), 'who allowed a blocked message and when is kept from the record sent again', JSON.stringify(allowed?.context))
check([null, 'yes', {}, { by: 'user-fake' }, { ...CONSENT, by: '' }, { ...CONSENT, by: 'x'.repeat(201) }, { ...CONSENT, by: 'a\u202eb' }, { ...CONSENT, at: 'yesterday' }].every((c) => ctxOf({ sent_with_consent: c })?.context === null), 'a consent without a usable person or time is left out, the incident stays')
check(ctxOf({ excerpt: EXC, excerpt_missing: 'no_range' })?.context?.excerpt_missing === undefined, 'a reason next to an excerpt is dropped')
const bad = (excerpt: unknown) => ctxOf({ excerpt })?.context
check([{ ...EXC, marker: { start: 5, end: 5 } }, { ...EXC, marker: { start: -1, end: 4 } }, { ...EXC, marker: { start: 3, end: EXC.text.length + 1 } }, { ...EXC, marker: { start: 1.5, end: 4 } }, { ...EXC, marker: null }, { ...EXC, text: 'x'.repeat(4097), marker: { start: 0, end: 1 } }, { ...EXC, text: '' }, 'text', 7]
  .every((e) => JSON.stringify(bad(e)) === '{"excerpt_missing":"other"}'), 'an excerpt with a bad marker, text or shape is left out (reason "other"), never cut')
check(bad({ ...EXC, text: 'x'.repeat(4096), marker: { start: 4090, end: 4096 } })?.excerpt?.marker.end === 4096, 'an excerpt of exactly 4096 characters with the marker at its end is kept')
check(bad({ ...EXC, first_line: 0 })?.excerpt?.first_line === null && bad({ ...EXC, first_line: 'x', cut_start: 'yes' })?.excerpt?.cut_start === false && bad({ ...EXC, first_line: 12, cut_end: true })?.excerpt?.first_line === 12, 'first_line and the cut flags are read defensively')
const limits = ctxOf({ agent_tool: 'x'.repeat(201), subject: { kind: 'file', text: 'y'.repeat(501) } })
check(limits?.context === null && limits.rule === 'text.secret.password', 'agent_tool over 200 and subject over 500 are dropped, the incident stays')
check(ctxOf({ agent_tool: 'x'.repeat(200), subject: { kind: 'command', text: 'y'.repeat(500) } })?.context?.subject?.text.length === 500, 'the limits themselves are allowed')
check(ctxOf({ subject: { kind: 'url', text: 'a' } })?.context === null && ctxOf({ subject: 'a', agent_tool: 7 })?.context === null, 'a subject of an unknown kind or shape and an agent_tool that is not text are dropped')
check(incidentContext({ excerpt: null, agent_tool: 'Bash' })?.agent_tool === 'Bash', 'a null excerpt is the same as none')
check(['Bash', 'mcp__partnerit__tmux_run', 'Zażółć'].every((t) => incidentContext({ agent_tool: t })?.agent_tool === t), 'the names of tools, also with letters of other scripts, are kept')
check(['Ba\u202esh', 'a\u200bb', 'a\nb', 'a\u0000b', 'a\u2028b'].every((t) => incidentContext({ agent_tool: t }) === null), 'a tool name with a control, direction, zero-width or separator character is left out of the context')
check(['ran', 'held', 'refused'].every((c) => ctxOf({ command: c })?.context?.command === c), 'what became of the command is kept')
check(['', 'RAN', 'a-later-value', 7, null, { ran: true }, ['ran']].every((c) => ctxOf({ command: c })?.context === null), 'an unknown value of command is left out, the incident stays')
const decidedCtx = foldIncident(full ?? undefined, item('incidents', 31, 'incident_state', 'inc-ctx', { incident_id: 'inc-ctx', state: { state: 'confirmed', by: 'user-fake-2', at: '2026-12-01T09:30:00.000Z' } }))
check(decidedCtx?.context?.excerpt?.text === EXC.text, 'a decision keeps the context')
check(foldIncident(undefined, item('incidents', 32, 'incident', 'inc-ctx2', null, { rejectedRule: 'bearer_value' }))?.context === undefined, 'a refused incident item has no context')

// ---- audit ----
const audit = (number: number, payload: Record<string, unknown>, extra: Partial<ModelItem> = {}) => foldAudit(item('audit', number, null, null, payload, extra))
const finished = audit(1, { seq: 1, ts: '2026-12-01T08:00:00.000Z', kind: 'tool_call_finished', user: 'u1', conversation: 'c1', system: 's1', host: 'h1', session: 'x1', data: { tool: 'tmux_run', outcome: { status: 'refused', reason: 'x' } }, hash: 'f'.repeat(64) })
check(finished.outcome === 'refused' && finished.tool === 'tmux_run' && finished.whoUser === 'u1' && finished.systemRef === 's1' && finished.seq === 1, 'an audit record gives the fields a manager filters by', JSON.stringify(finished))
check(audit(2, { seq: 2, kind: 'approval_approved', data: {} }).outcome === 'approved' && audit(3, { seq: 3, kind: 'approval_timed_out' }).outcome === 'timed_out' && audit(4, { seq: 4, kind: 'login' }).outcome === null, 'approval records have an outcome; other kinds none')
check(audit(5, { seq: 5, kind: 'tool_call_finished', data: { tool: 'tmux_ssh_run', outcome: { status: 'pending', code: 'held_for_approval' } } }).outcome === 'pending', 'a held tool call is pending, not an error (job-mltw)')
check(
  audit(14, { seq: 14, kind: 'ssh_command_blocked' }).outcome === 'refused' && audit(15, { seq: 15, kind: 'web_origin_refused' }).outcome === 'refused' && audit(16, { seq: 16, kind: 'rdp_connect_failed' }).outcome === 'error' &&
    audit(17, { seq: 17, kind: 'web_crashed' }).outcome === 'error' && audit(18, { seq: 18, kind: 'web_secret_cancelled' }).outcome === 'cancelled' && audit(19, { seq: 19, kind: 'web_click' }).outcome === null,
  'a kind that says in its name that something was refused or failed has an outcome',
)
const stub = audit(5, { seq: 5, kind: 'tool_call_finished', data: {}, withheld: { reason: 'oversized', bytes: 9 } })
check(stub.withheld === 'oversized' && stub.outcome === null, 'a stub of the application is marked withheld')
const rejected = audit(6, {}, { payload: null, rejectedRule: 'jwt_value', kind: 'login', object: '6' })
check(rejected.rejectedRule === 'jwt_value' && rejected.kind === 'login' && rejected.seq === 6 && rejected.whoUser === null, 'a refused audit item keeps its number, kind and seq and nothing of the payload')

// Web records (crates/web-tools/src/ctx.rs): custom kinds, session `web-<n>`, the origin as system and host. The server
// has no list of kinds it accepts, so a kind it has never seen is folded like any other.
const webClick = audit(7, { seq: 7, ts: '2026-12-01T08:10:00.000Z', kind: 'web_click', user: 'u1', conversation: 'c1', system: 'https://panel.example.test', host: 'https://panel.example.test', session: 'web-1', data: { tab: 1, origin: 'https://panel.example.test', role: 'button', name: 'Save', session: 'web-1' }, hash: 'e'.repeat(64) })
check(webClick.kind === 'web_click' && webClick.sessionRef === 'web-1' && webClick.systemRef === 'https://panel.example.test' && webClick.hostRef === 'https://panel.example.test' && webClick.outcome === null, 'a web audit record gives the session and the origin as its place', JSON.stringify(webClick))
const webEnded = audit(8, { seq: 8, kind: 'web_ended', data: { code: 'browser_ended', reason: 'closed' } })
check(webEnded.kind === 'web_ended' && audit(9, { seq: 9, kind: 'web_never_seen_before', data: {} }).kind === 'web_never_seen_before', 'a web kind, known or not, is stored as sent')
// The server of a session record (crates/audit/src/server.rs): `data.context.server` next to `data.context.core`; a record
// without it, or with something else there, has none.
const onServer = audit(10, { seq: 10, kind: 'ssh_command_sent', host: '3f0c1b5e-0000-4000-8000-0000000000a1', session: 'ssh-0123456789ab', data: { command: 'uptime', context: { server: 'web-01.example.test:2222', core: { instance: 'core-fake-1', host: 'jump-fake', account: 'operator-fake' } } } })
check(onServer.serverRef === 'web-01.example.test:2222' && onServer.hostRef === '3f0c1b5e-0000-4000-8000-0000000000a1' && onServer.core?.host === 'jump-fake', 'a session record gives its server, its host id and its core', JSON.stringify(onServer))
check(audit(11, { seq: 11, kind: 'ssh_command_sent', data: { command: 'uptime' } }).serverRef === null && audit(12, { seq: 12, kind: 'x', data: { context: { server: 7 } } }).serverRef === null && audit(13, { seq: 13, kind: 'x', data: { context: 'text' } }).serverRef === null, 'a record without a server, or with one that is no text, has none')
const webIncident = foldIncident(undefined, item('incidents', 9, 'incident', 'inc-web-1', record({
  incident_id: 'inc-web-1', id: 'inc-web-1', where: { system: 'https://panel.example.test', host: 'https://panel.example.test', session: 'web-2' },
  location: { origin: { kind: 'tool_call', tool: 'tmux_web_snapshot', call_id: 'c7' }, field: 'output', line: 1, offset: 5 },
})))
check(webIncident?.systemRef === 'https://panel.example.test' && webIncident.hostRef === 'https://panel.example.test' && webIncident.sessionRef === 'web-2' && webIncident.tool === 'tmux_web_snapshot', 'an incident of a web page keeps the origin as system and host, the session and the tool', JSON.stringify(webIncident))

const intact = chainState({ lastNumber: 9, lastHash: 'h9' }, [])
check(intact.intact && intact.continuous_to === 9 && intact.break_count === 0 && intact.head === 'h9', 'a chain without flags is continuous up to the last stored number')
const broken = chainState({ lastNumber: 9, lastHash: 'h9' }, [{ number: 7, reason: 'broken_link' }, { number: 4, reason: 'broken_link' }])
check(!broken.intact && broken.continuous_to === 3 && broken.break_count === 2 && broken.breaks[0]?.number === 4, 'a chain with breaks is continuous up to the record before the first one, and the breaks are listed by number')
check(chainState({ lastNumber: 3, lastHash: 'h' }, [{ number: 1, reason: 'bad_start' }]).continuous_to === 0, 'a chain that breaks at its first record is continuous up to 0')
check(chainState({ lastNumber: 99, lastHash: 'h' }, Array.from({ length: 60 }, (_, i) => ({ number: i + 2, reason: null }))).breaks.length === 50, 'the list of breaks is bounded')
{
  // The query reads only the first breaks of a device; the count comes from the database.
  const first = chainState({ lastNumber: 5000, lastHash: 'h' }, Array.from({ length: 50 }, (_, i) => ({ number: i + 10, reason: 'bad_hash' })), 50, 4321)
  check(first.break_count === 4321 && first.breaks.length === 50 && first.continuous_to === 9 && !first.intact, 'the break count can be given apart from the listed breaks (it is counted in the database)')
}

// ---- query parsing ----
const refuses = (run: () => unknown) => {
  try {
    run()
    return null
  } catch (error) {
    return error instanceof ParamError ? error.message : `unexpected ${error}`
  }
}
check(listParams({}, ['a', 'b'] as const, 'a').limit === 50 && listParams({}, ['a', 'b'] as const, 'a').order === 'desc', 'defaults: page 1, limit 50, the default sort, newest first')
check(refuses(() => listParams({ limit: '201' }, ['a'] as const, 'a'))?.includes('limit') === true, 'a page size above 200 is refused')
check(refuses(() => listParams({ page: '0' }, ['a'] as const, 'a'))?.includes('page') === true, 'page 0 is refused')
check(refuses(() => listParams({ sort: 'nope' }, ['a'] as const, 'a'))?.includes('sort must be one of: a') === true, 'an unknown sort field is refused with the allowed ones')
check(refuses(() => oneOf({ state: ['open', 'open'] }, 'state', ['open'] as const))?.includes('once') === true, 'a repeated parameter is refused')
check(refuses(() => time({ from: 'yesterday' }, 'from'))?.includes('ISO 8601') === true && time({ from: '2026-12-01' }, 'from')?.toISOString() === '2026-12-01T00:00:00.000Z', 'a time must be ISO 8601')
check(refuses(() => integer({ priority: '1.5' }, 'priority', 0, 9)) !== null && integer({ priority: '2' }, 'priority', 0, 9) === 2, 'an integer parameter is checked')
check(refuses(() => known({ stat: 'open' }, ['state']))?.includes('unknown parameter "stat"') === true && refuses(() => known({ page: '2' }, ['state'])) === null, 'an unknown parameter is refused, the paging ones are always known')

// ---- registry ----
const fps = fingerprintsOf([{ kind: 'ssh-host-key', algorithm: 'ED25519', value: 'SHA256:ZmFrZQ' }, { kind: 'password', value: 'x' }, 'junk', { kind: 'rdp-certificate', value: 'y'.repeat(201) }])
check(fps.length === 1 && fps[0]!.value === 'SHA256:ZmFrZQ' && fps[0]!.algorithm === 'ED25519', 'only fingerprints of a known kind with a bounded value are folded', JSON.stringify(fps))
check(fingerprintsOf(null).length === 0 && fingerprintsOf({ kind: 'ssh-host-key' }).length === 0, 'a fingerprint list that is not a list is ignored')
const lookupRefused = (body: unknown) => {
  try {
    parseLookup(body)
    return null
  } catch (error) {
    return error instanceof BadRequest ? error.message : `unexpected ${error}`
  }
}
const parsed = parseLookup({ v: 1, fingerprints: [{ kind: 'ssh-host-key', value: 'SHA256:ZmFrZQ', algorithm: 'ED25519' }], machine_name: 'web01' })
check(parsed.fingerprints.length === 1 && parsed.machineName === 'web01', 'a lookup body with fingerprints and a machine name is read')
check(lookupRefused({ v: 2, fingerprints: [] }) !== null && lookupRefused([]) !== null, 'a lookup body of another version or shape is refused')
check(lookupRefused({ v: 1, fingerprints: [] })?.includes('1 to 20') === true, 'a lookup without fingerprints is refused')
check(lookupRefused({ v: 1, fingerprints: Array.from({ length: 21 }, () => ({ kind: 'ssh-host-key', value: 'v' })) })?.includes('1 to 20') === true, 'a lookup with more than 20 fingerprints is refused')
check(lookupRefused({ v: 1, fingerprints: [{ kind: 'password', value: 'v' }] })?.includes('kind') === true, 'a fingerprint of an unknown kind is refused')
check(lookupRefused({ v: 1, fingerprints: [{ kind: 'ssh-host-key', value: 'v' }], machine_name: 'x'.repeat(256) })?.includes('machine_name') === true, 'an overlong machine name is refused')

// ---- the kinds the pages offer ----
// The desktop application writes these RDP, VNC, console and web kinds (crates/rdp-tools, crates/vnc-tools, crates/console, crates/web-tools); each
// one needs an entry in the filter list and a label in both catalogues.
const desktopKinds = [
  'rdp_connect', 'rdp_connected', 'rdp_connect_failed', 'rdp_disconnect', 'rdp_ended', 'rdp_resized', 'rdp_drive', 'rdp_worker', 'rdp_exec_sent', 'rdp_exec_result',
  'rdp_exec_timeout', 'rdp_put', 'rdp_input_blocked', 'rdp_lease_refused', 'rdp_paused', 'rdp_resumed', 'rdp_password_prompt', 'rdp_certificate_prompt',
  'vnc_connect', 'vnc_connected', 'vnc_connect_failed', 'vnc_disconnect', 'vnc_ended', 'vnc_resized', 'vnc_lease_refused', 'vnc_paused', 'vnc_resumed', 'vnc_password_prompt',
  'console_connect', 'console_password_prompt', 'console_connected', 'console_connect_failed', 'console_send', 'console_keys', 'console_break', 'console_ended', 'console_disconnect', 'console_paused', 'console_resumed', 'console_input_blocked', 'console_lease_refused', 'console_person_refused',
  'web_opened', 'web_navigated', 'web_origin_allowed', 'web_origin_refused', 'web_click', 'web_key', 'web_text', 'web_select', 'web_dialog', 'web_certificate',
  'web_secret_provided', 'web_secret_cancelled', 'web_file_chooser', 'web_download', 'web_tab', 'web_paused', 'web_resumed', 'web_user_asked', 'web_input_blocked',
  'web_lease_refused', 'web_crashed', 'web_disconnect', 'web_ended',
]
const listed: readonly string[] = AUDIT_KINDS
check(desktopKinds.every((k) => listed.includes(k)), 'every RDP, VNC, console and web kind is in the filter list', desktopKinds.filter((k) => !listed.includes(k)).join())
check(new Set(AUDIT_KINDS).size === AUDIT_KINDS.length, 'no kind is listed twice')
const labelOf = (catalogue: { auditKind: Record<string, string> }, kind: string) => catalogue.auditKind[kind]
check(AUDIT_KINDS.every((k) => labelOf(en, k) && labelOf(pl, k)), 'every listed kind has an English and a Polish label', AUDIT_KINDS.filter((k) => !labelOf(en, k) || !labelOf(pl, k)).join())

process.exit(fails > 0 ? 1 : 0)
