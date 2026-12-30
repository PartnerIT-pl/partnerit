// What the application's services show in the page: the open questions of `ssh` and `su` (the password window), the
// questions of RDP connections (`rdp-prompts`: a certificate, a password), the password questions of VNC connections
// (`vnc-prompts`) and of device consoles (`console-prompts`), the messages to agents that were blocked because of a possible secret (`secret-prompts`), the questions of web sessions (`web-prompts`: a new site, a certificate, a password or one-time code,
// an HTTP login, the agent's request to the user) and the
// commands held for the user's approval (the approval panel), and the agent launches with their guard state. Read once, then replaced by the `ssh-prompts` and
// `approvals` events; what became of a held command that no longer waits comes with `approvals-ended`. No typed answer is ever kept here: the password field's value goes straight to Rust.
//
// Several cores (src-tauri/src/links.rs): the questions and the held commands are kept per core, since every linked core
// may ask, and shown together, each with its `core`, so the answer goes to the core that asked. The other lists
// (sessions, agents, synchronisation, incidents) are the active core's: they are read again when another core becomes
// active. The agents and the sessions of every linked core are also kept apart (`agentsOf`, `sessionsOf`), and the
// ends of every linked core's agents are noted, so a tab of a core that is not the active one shows its own state: its
// agent's guard, warnings and end, whether the person controls its desktop, the session a watching tab shows. Every row
// of those lists carries its `core`, and every lookup that matches a tab to an agent or a session names the tab's core:
// terminal ids and session names are each core's own, so a tab of one core never matches another core's agent or
// session, whichever core is active.
import { shortHost } from './serial-line'
import { noteDeadlines } from './question-deadlines'
import { reactive, watch } from 'vue'
import { cores, itemKey } from './cores'
import { readTools } from './tools'
import { app, isStandalone } from './state'
import { needsAttention } from './incident-alert'
import { isDesktopKind, isKept } from './session-control'
import { resendCloses } from './undelivered-closes'
import { api, listenCore, listenShown, shownCore, type DisplayShown, type DisplayView, type AgentEnded, type AgentView, type ConsolePromptsView, type ConsoleQuestion, type EndedHoldView, type HoldView, type IncidentCounts, type PromptNotice, type PromptsView, type Question, type RdpPromptsView, type RdpQuestion, type SecretPromptsView, type SecretQuestion, type SessionRow, type SyncView, type VncPromptsView, type VncQuestion, type WebPromptsView, type WebQuestion, type WebStatus } from './api'

export interface Held {
  view: HoldView
  /** `performance.now()` when the view arrived: the time left counts down from here. */
  received: number
}

/** A hold that no longer waits, with the decision the person sent for it from this window, if any. */
export interface EndedHold extends EndedHoldView {
  decided: 'approve' | 'cancel' | null
}

/**
 * An agent whose program ended by itself (`agent_ended`), kept while its tab is open. The launch has left `agents` by
 * then, so the directory it last worked in is kept with it.
 */
export interface EndedAgent extends AgentEnded {
  directory: string | null
}

export const services = reactive({
  prompts: { questions: [], notices: [] } as PromptsView,
  /** The open RDP questions (certificate, password), oldest first: RdpPromptDialog.vue shows the first. */
  rdpPrompts: [] as RdpQuestion[],
  /** The open VNC password questions, oldest first: VncPromptDialog.vue shows the first. */
  vncPrompts: [] as VncQuestion[],
  /** The open password questions of device consoles, oldest first. */
  consolePrompts: [] as ConsoleQuestion[],
  /** The open questions of web sessions, oldest first: WebPromptDialog.vue shows the first (the agent's requests the
   * user chose to answer in the page wait in the page's tab instead, see `askInPage`). */
  webPrompts: [] as WebQuestion[],
  /** The person's messages to agents that were not sent because of a possible secret, oldest first within a core. They stand in the
   *  approval panel after the held commands (held-messages.ts), and nothing waits for their answer. Every window has them all. */
  messages: [] as SecretQuestion[],
  /** The `ask_user` questions the user is answering in the page itself (with control taken): their keys (`itemKey`). */
  askInPage: [] as string[],
  /** Whether an installed browser is found; null until the page asked (`web_status`). */
  webStatus: null as WebStatus | null,
  holds: [] as Held[],
  /** The holds that no longer wait, the latest first within each core. A hold is here before it leaves `holds`. */
  endedHolds: [] as EndedHold[],
  panelOpen: false,
  /** The agent launches of this login, by terminal. */
  agents: [] as AgentView[],
  /** The agents whose program ended by itself, oldest first; TerminalWorkspace.vue decides what their tabs do. */
  ended: [] as EndedAgent[],
  /** The remote sessions of this login (the sessions panel). */
  sessions: [] as SessionRow[],
  /** The display sessions of the active core (the desktops the core keeps for programs with a graphical interface). */
  displays: [] as DisplayView[],
  /** Where display sessions are shown now, a tab or a separate window (`display-place`). */
  displayPlaces: [] as DisplayShown[],
  /** `performance.now()` when `sessions` arrived: the lease countdowns run from here. */
  sessionsReceived: 0,
  sessionsOpen: false,
  /** The synchronisation status; null before the first one arrives. */
  sync: null as SyncView | null,
  syncOpen: false,
  /** How many incidents wait for a decision, and the revision that tells the incident view its list is stale. */
  incidents: { open: 0, total: 0, revision: 0 } as IncidentCounts,
  /** How many of the open ones ask for attention (incident-alert.ts); null when their list could not be read. */
  incidentsUrgent: 0 as number | null,
  /** The counts above were read once after the login: later increases are new incidents (a notification). */
  inboxRead: false,
})

/** The agent launches, the remote sessions and the display sessions of each linked core, by core id (the active core's included). */
const coreLists = reactive({ agents: new Map<string, AgentView[]>(), sessions: new Map<string, SessionRow[]>(), displays: new Map<string, DisplayView[]>() })

/** The agent launches of `core` (none: the active core), each with its `core`; empty while the page has not read them. */
export function agentsOf(core?: string | null): AgentView[] {
  const id = core === undefined ? shownCore() : core
  return id ? (coreLists.agents.get(id) ?? []) : []
}

/** The remote sessions of `core` (none: the active core), each with its `core`, without the SSH tunnels of VNC sessions. */
export function sessionsOf(core?: string | null): SessionRow[] {
  const id = core === undefined ? shownCore() : core
  return (id ? (coreLists.sessions.get(id) ?? []) : []).filter((s) => !HIDDEN_KINDS.includes(s.kind) && !isKept(s))
}

/** The display sessions of `core` (none: the active core), each with its `core`; empty while the page has not read them. */
export function displaysOf(core?: string | null): DisplayView[] {
  const id = core === undefined ? shownCore() : core
  return id ? (coreLists.displays.get(id) ?? []) : []
}

/** The list of `core`'s display sessions has been read: a display tab whose session is not on it has ended. */
export function displaysKnown(core?: string | null): boolean {
  const id = core === undefined ? shownCore() : core
  return Boolean(id && coreLists.displays.has(id))
}

function setCoreAgents(core: string, views: AgentView[]): void {
  coreLists.agents.set(core, views.map((view) => ({ ...view, core })))
}

function setCoreSessions(core: string, rows: SessionRow[]): void {
  coreLists.sessions.set(core, rows.map((row) => ({ ...shortHost(row), core })))
}

function setSessions(core: string | null, rows: SessionRow[]): void {
  services.sessionsReceived = performance.now()
  services.sessions = rows.map((row) => ({ ...shortHost(row), core: core ?? undefined }))
}

/** The last known state of each display session, by itemKey(core, name): a tab of an ended session keeps its name. */
const lastDisplays = new Map<string, DisplayView>()

function setCoreDisplays(core: string, views: DisplayView[]): void {
  const list = views.map((view) => ({ ...view, core }))
  coreLists.displays.set(core, list)
  for (const view of list) lastDisplays.set(itemKey(core, view.name), view)
  if (core === shownCore()) services.displays = list.map((view) => ({ ...view }))
}

function setAgents(core: string | null, views: AgentView[]): void {
  services.agents = views.map((view) => ({ ...view, core: core ?? undefined }))
}

/** A core's launches, and its sessions, in its own list and, for the active core, in the list on screen. */
function showAgents(core: string, views: AgentView[]): void {
  setCoreAgents(core, views)
  if (core === shownCore()) setAgents(core, views)
}

function showSessions(core: string, rows: SessionRow[]): void {
  setCoreSessions(core, rows)
  if (core === shownCore()) setSessions(core, rows)
}

/** Whether a row of the active core's lists belongs to `core` (a tab's core; none: the active core). */
const ofCore = (row: { core?: string }, core: string | null | undefined): boolean => (row.core ?? null) === (core === undefined ? shownCore() : core)

/** The agent launches of `core` (none: the active core): the active core's list, or the core's own list. */
export function agentsFor(core?: string | null): AgentView[] {
  const id = core === undefined ? shownCore() : core
  return id === shownCore() ? services.agents.filter((a) => ofCore(a, id)) : agentsOf(id)
}

/** The session rows of `core` (none: the active core), tunnels included: the active core's list, or the core's own. */
function sessionRowsOf(core?: string | null): SessionRow[] {
  const id = core === undefined ? shownCore() : core
  if (id === shownCore()) return services.sessions.filter((s) => ofCore(s, id))
  return id ? (coreLists.sessions.get(id) ?? []) : []
}

/** The session rows of every core the page keeps lists of: the active core's and every other linked core's. */
export function everyCoreSessions(): SessionRow[] {
  const active = shownCore()
  const others = [...coreLists.sessions.entries()].filter(([core]) => core !== active).flatMap(([, rows]) => rows)
  return [...services.sessions, ...others]
}

/** The remote sessions, without the tunnels (a tunnel is part of its session, not one of its own) and without the kept rows of
 *  web sessions that are gone (session-control.ts `isKept`): what the counters count. */
const HIDDEN_KINDS: readonly string[] = ['tunnel']
export const remoteSessions = (): SessionRow[] => services.sessions.filter((s) => !HIDDEN_KINDS.includes(s.kind) && !isKept(s))

/**
 * The kinds of session whose picture the window shows. Of RDP, VNC and web sessions the user takes control, and the
 * agents are paused; a web session's page is a picture on the same transport as a remote desktop
 * (src-tauri/src/web_view.rs). A display session (`display`, a desktop the core keeps for programs with a graphical
 * interface) is not a session row: it is on its own list (`displays`), and the person's input always reaches it.
 */
export type DesktopKind = 'rdp' | 'vnc' | 'web' | 'display'
export { isDesktopKind, userHasControl, type ControlKind } from './session-control'

/** The display session `name` of `core` (none: the active core), while it exists. */
export function displayOf(name: string, core?: string | null): DisplayView | undefined {
  return displaysOf(core).find((d) => d.name === name)
}

/** The display session as it is now or, once it is gone, as it was last seen (for its name only). */
export function displaySeen(name: string, core?: string | null): DisplayView | undefined {
  return displayOf(name, core) ?? lastDisplays.get(itemKey(core ?? null, name))
}

/** Where the display session `name` of `core` is shown now, if it is. */
export function displayPlaceOf(name: string, core: string | null): DisplayShown | undefined {
  return services.displayPlaces.find((p) => p.name === name && p.core === core)
}

/**
 * The session row with this name and kind, if it still exists. The kind matters: an SSH and an RDP session may share a
 * name (`ai-<host>`), and each kind has its own commands.
 */
export function sessionOf(name: string, kind: SessionRow['kind'] | 'display' = 'ssh', core?: string | null): SessionRow | undefined {
  return sessionRowsOf(core).find((s) => s.name === name && s.kind === kind)
}

/** The launch shown in the tab of `terminal` on `core` (none: the active core), if it is an agent's. */
export function agentOf(terminal: string | null, core?: string | null): AgentView | undefined {
  return terminal ? agentsFor(core).find((a) => a.terminal === terminal) : undefined
}

/** How the agent of the tab of `terminal` on `core` ended by itself, while that tab is still open. */
export function endedOf(terminal: string | null, core?: string | null): EndedAgent | undefined {
  return terminal ? services.ended.find((e) => e.terminal === terminal && ofCore(e, core)) : undefined
}

/** A clean end: the program exited by itself with code 0 (the user typed `/exit`). Everything else is not. */
export function endedCleanly(e: AgentEnded): boolean {
  return e.reason === 'exited' && e.exit_code === 0 && e.signal == null
}

/** The tab of `terminal` on `core` is gone: nothing about its agent's end is kept. */
export function forgetEnded(terminal: string, core?: string | null): void {
  const i = services.ended.findIndex((e) => e.terminal === terminal && ofCore(e, core))
  if (i >= 0) services.ended.splice(i, 1)
}

/** The agents whose end the page has taken in (`itemKey(core, conversation)`), so a reading after a gap adds each once. */
const heardEnded = new Set<string>()

/**
 * An agent's program ended by itself, told by `agent_ended` or found by a reading after a gap: the tab of its
 * terminal shows it (TerminalWorkspace.vue). An end already taken in is not taken again.
 */
function noteEnded(ended: AgentEnded, core: string | null): void {
  const key = itemKey(core ?? undefined, ended.conversation)
  if (heardEnded.has(key)) return
  heardEnded.add(key)
  forgetEnded(ended.terminal, core)
  services.ended.push({ ...ended, core: core ?? undefined, directory: agentsFor(core).find((a) => a.terminal === ended.terminal)?.current_directory ?? null })
}

/** What each core asks, by core id: the questions and the held commands (see the head of this file). */
const asked = {
  prompts: new Map<string, PromptsView>(),
  rdp: new Map<string, RdpQuestion[]>(),
  vnc: new Map<string, VncQuestion[]>(),
  console: new Map<string, ConsoleQuestion[]>(),
  web: new Map<string, WebQuestion[]>(),
  secrets: new Map<string, SecretQuestion[]>(),
  holds: new Map<string, Held[]>(),
  ended: new Map<string, EndedHoldView[]>(),
}

/** Every core's items in one list, each with its core. */
function merged<T extends { core?: string }>(by: Map<string, T[]>): T[] {
  return [...by.entries()].flatMap(([core, items]) => items.map((item) => ({ ...item, core })))
}

/** Every question the cores ask, in every window: a window shows only those that it is the one to ask (question-owner.ts), and
 *  only they are in `services`. */
export const heard = reactive({ questions: [] as Question[], notices: [] as PromptNotice[], rdp: [] as RdpQuestion[], vnc: [] as VncQuestion[], console: [] as ConsoleQuestion[], web: [] as WebQuestion[] })
export type SessionQueue = 'ssh' | 'rdp' | 'vnc' | 'console' | 'web'
export interface QuestionGate {
  asks: (queue: SessionQueue, q: { core?: string; id: number | string }) => boolean
  notice: (n: PromptNotice) => boolean
}
let gate: QuestionGate | null = null
/** Puts the choice of the window's own questions in front of `services`. */
export function gateQuestions(by: QuestionGate): void {
  gate = by
}
/** Takes the window's questions from those heard; again whenever the choice changes. */
export function showQuestions(): void {
  const of = <T extends { core?: string; id: number | string }>(queue: SessionQueue, list: T[]) => list.filter((q) => gate?.asks(queue, q) ?? true)
  services.prompts = { questions: of('ssh', heard.questions), notices: heard.notices.filter((n) => gate?.notice(n) ?? true) }
  services.rdpPrompts = of('rdp', heard.rdp)
  services.vncPrompts = of('vnc', heard.vnc)
  services.consolePrompts = of('console', heard.console)
  services.webPrompts = of('web', heard.web)
}

function setPrompts(core: string, view: PromptsView): void {
  noteDeadlines('ssh', core, view.questions)
  asked.prompts.set(core, view)
  const all = [...asked.prompts.entries()]
  Object.assign(heard, {
    questions: all.flatMap(([c, v]) => v.questions.map((q) => ({ ...q, core: c }))),
    notices: all.flatMap(([c, v]) => v.notices.map((n) => ({ ...n, core: c }))),
  })
  showQuestions()
}

function setRdp(core: string, questions: RdpQuestion[]): void {
  noteDeadlines('rdp', core, questions)
  asked.rdp.set(core, questions)
  heard.rdp = merged(asked.rdp)
  showQuestions()
}

function setVnc(core: string, questions: VncQuestion[]): void {
  noteDeadlines('vnc', core, questions)
  asked.vnc.set(core, questions)
  heard.vnc = merged(asked.vnc)
  showQuestions()
}

function setConsole(core: string, questions: ConsoleQuestion[]): void {
  noteDeadlines('console', core, questions)
  asked.console.set(core, questions)
  heard.console = merged(asked.console)
  showQuestions()
}

function setWeb(core: string, questions: WebQuestion[]): void {
  noteDeadlines('web', core, questions)
  asked.web.set(core, questions)
  heard.web = merged(asked.web)
  showQuestions()
  forgetAnswered()
}

function setSecrets(core: string, questions: SecretQuestion[]): void {
  asked.secrets.set(core, questions)
  services.messages = merged(asked.secrets)
}

/** The question has its answer, or is gone: it leaves the page before the core's event says so. */
export function dropMessage(core: string | undefined, id: number): void {
  if (core !== undefined) setSecrets(core, (asked.secrets.get(core) ?? []).filter((q) => q.id !== id))
}

/** The place of each held command in the panel: the order they came in, except that a call held again (the old question then
 *  ends as `replaced`) stands where its old question stood, not at the end. */
const places = new Map<string, number>()
let lastPlace = 0
export const sameCall = (a: HoldView, b: HoldView): boolean =>
  a.core === b.core && a.command === b.command && a.menu?.says === b.menu?.says && a.conversation === b.conversation && JSON.stringify(a.origin) === JSON.stringify(b.origin)

function setHolds(core: string, views: HoldView[]): void {
  const now = performance.now()
  const before = asked.holds.get(core) ?? []
  const next = views.map((view) => ({ view: { ...view, core }, received: now }))
  const place = (h: { view: HoldView }) => places.get(itemKey(core, h.view.id))!
  for (const h of next) {
    const key = itemKey(core, h.view.id)
    if (places.has(key)) continue
    const old = before.find((x) => sameCall(x.view, h.view))
    places.set(key, old ? place(old) : ++lastPlace)
  }
  for (const h of before) if (!next.some((x) => x.view.id === h.view.id)) places.delete(itemKey(core, h.view.id))
  asked.holds.set(core, next.sort((a, b) => place(a) - place(b)))
  services.holds = [...asked.holds.values()].flat()
}

/** The decisions sent from this window, by `itemKey(core, id)`, while their hold is in one of the two lists. */
const decided = new Map<string, 'approve' | 'cancel'>()

function showEndedHolds(): void {
  services.endedHolds = merged(asked.ended).map((h) => ({ ...h, decided: decided.get(itemKey(h.core, h.id)) ?? null }))
}

function setEndedHolds(core: string, views: EndedHoldView[]): void {
  asked.ended.set(core, views)
  showEndedHolds()
  const known = new Set([...services.endedHolds.map((h) => itemKey(h.core, h.id)), ...services.holds.map((h) => itemKey(h.view.core, h.view.id))])
  for (const key of decided.keys()) if (!known.has(key)) decided.delete(key)
}

/**
 * Sends the person's decision on a hold and remembers it. Answered while the link's question is open, the core gives no
 * result of its own: `services.endedHolds` then says what became of the hold, and `cameTooLate` whether the decision
 * counted. Rejects like `api.approvalDecide`.
 */
export async function decideHold(id: string, decision: 'approve' | 'cancel', core?: string): Promise<void> {
  decided.set(itemKey(core, id), decision)
  // The hold may have ended before the decision.
  showEndedHolds()
  await api.approvalDecide(id, decision, core)
}

/** The person decided in this window, but the hold had already ended in another way. */
export function cameTooLate(h: EndedHold): boolean {
  if (h.decided === 'approve') return h.state !== 'approved' && h.state !== 'withdrawn'
  return h.decided === 'cancel' && h.state !== 'cancelled'
}

/** A core whose link is not up asks nothing: its questions and held commands leave the page. */
function forgetCore(core: string): void {
  coreLists.agents.delete(core)
  coreLists.sessions.delete(core)
  coreLists.displays.delete(core)
  if (core === shownCore()) services.displays = []
  if (!asked.prompts.has(core) && !asked.rdp.has(core) && !asked.vnc.has(core) && !asked.console.has(core) && !asked.web.has(core) && !asked.secrets.has(core) && !asked.holds.has(core) && !asked.ended.has(core)) return
  setPrompts(core, { questions: [], notices: [] })
  setRdp(core, [])
  setVnc(core, [])
  setConsole(core, [])
  setWeb(core, [])
  setSecrets(core, [])
  setHolds(core, [])
  setEndedHolds(core, [])
  for (const by of Object.values(asked)) by.delete(core)
}

/**
 * The synchronisation exists in this work mode. In the standalone mode it does not, and nothing of it is shown or
 * reachable: no indicator, no panel, no shortcut, no notification. The mode is known from the first snapshot of the
 * application's state; the status `disabled` says the same once it has arrived.
 */
export function syncShown(): boolean {
  return !isStandalone() && services.sync?.state !== 'disabled'
}

/** How many times each list of each core was sent by an event (`itemKey(core, event)`). */
const sent = new Map<string, number>()

/** Subscribes to an event that carries a whole list of a core, and counts it for `readList`. */
export async function listenList<T>(event: string, set: (value: T, core: string) => void): Promise<() => void> {
  return listenCore<T>(event, (value, core) => {
    const key = itemKey(core, event)
    sent.set(key, (sent.get(key) ?? 0) + 1)
    set(value, core)
  })
}

/**
 * Reads the list that `event` keeps up to date. The answer and the events come by two ways, so an event of a later change
 * can arrive first: the list it brought stays, and the older answer is dropped (a closed agent would stay listed).
 */
export async function readList<T>(event: string, core: string, read: () => Promise<T>, set: (value: T) => void): Promise<void> {
  const key = itemKey(core, event)
  const before = sent.get(key)
  const value = await read()
  if (sent.get(key) === before) set(value)
}

/** Subscribes first, then reads, so a change between the two is not lost. */
export async function initServices(): Promise<void> {
  await listenList<PromptsView>('ssh-prompts', (view, core) => setPrompts(core, view))
  await listenList<RdpPromptsView>('rdp-prompts', (view, core) => setRdp(core, view.questions))
  await listenList<VncPromptsView>('vnc-prompts', (view, core) => setVnc(core, view.questions))
  await listenList<ConsolePromptsView>('console-prompts', (view, core) => setConsole(core, view.questions))
  await listenList<WebPromptsView>('web-prompts', (view, core) => setWeb(core, view.questions))
  await listenList<SecretPromptsView>('secret-prompts', (view, core) => setSecrets(core, view.questions))
  await listenList<HoldView[]>('approvals', (views, core) => setHolds(core, views))
  await listenList<EndedHoldView[]>('approvals-ended', (views, core) => setEndedHolds(core, views))
  await listenList<AgentView[]>('agents', (views, core) => showAgents(core, views))
  // Sent before the `agents` event that no longer lists the launch, so its last directory can still be read here. Every
  // linked core's: a tab of a core that is not the active one shows its agent's end too.
  await listenCore<AgentEnded>('agent_ended', (ended, core) => noteEnded(ended, core))
  await listenList<SessionRow[]>('sessions', (rows, core) => showSessions(core, rows))
  await listenList<DisplayView[]>('display_sessions', (views, core) => setCoreDisplays(core, views))
  await listenShown<SyncView>('sync', (view) => {
    services.sync = view
  })
  await listenShown<IncidentCounts>('incidents', (counts) => {
    services.incidents = counts
    void readUrgent()
  })
  // The window may start with no linked core (the choice of the work mode, the login screen without an address, a core
  // not linked yet): the lists cannot be read then (`core_not_linked`) and that is no failure of the window; the core's
  // events bring them once it is linked, as after any list that cannot be read now (reloadServices).
  await reloadServices()
  // Another active core: its lists. A core whose link came up: what it asks; one whose link ended: nothing.
  watch(
    () => app.state?.active_core,
    (core, before) => {
      if (core === before) return
      // The lists are the active core's: the other core's rows leave at once, its own come with the reading.
      setAgents(core ?? null, [])
      setSessions(core ?? null, [])
      services.displays = displaysOf(core ?? null).map((view) => ({ ...view }))
      void reloadServices()
    },
  )
  const up = new Set<string>()
  watch(
    () => cores.view,
    (view) => {
      for (const row of view?.cores ?? []) {
        const linked = row.link?.state === 'linked'
        // A tab the person closed while this core's link was down: its close is sent now, so an agent's launch does not
        // go on without its tab (job-byxo). The core's `agents` event then drops it from the lists.
        if (linked && !up.has(row.id)) void resendCloses((id, core) => api.close(id, core), row.id)
        if (linked && !up.has(row.id) && row.id !== shownCore()) void reloadQueues(row.id)
        // A core being linked keeps what it asks: the window's own RDP link asks the certificate and the password
        // under the core's id while it links (rdp_link.rs), before the link is up.
        const linking = row.link?.state === 'connecting' || (row.link?.state === 'failed' && Boolean(row.link.reconnect))
        if (!linked && !linking) forgetCore(row.id)
        if (linked) up.add(row.id)
        else up.delete(row.id)
      }
    },
    // The cores linked before the page subscribed ask as well: their questions are read at once.
    { immediate: true },
  )
}

async function readAgents(core: string): Promise<void> {
  // `agent_ended` is sent once and not replayed: an agent that ended while the link was down is found here. Before the list
  // that no longer has it, as with the events: its last directory is read from the list on screen.
  for (const e of (await api.agentsEnded(core)) ?? []) noteEnded(e, core)
  await readList('agents', core, () => api.agentsList(core), (v) => showAgents(core, v))
}

/** Reads what the core `core` asks: its questions and held commands. */
async function readQueues(core: string): Promise<void> {
  // The agents first: they say whose tab a question belongs to, and so which window asks it (question-owner.ts). When they
  // cannot be read, the questions are read all the same.
  const agentsFailed = await readAgents(core).then(() => null, (error: unknown) => ({ error }))
  await readList('ssh-prompts', core, () => api.promptsPending(core), (v) => setPrompts(core, v))
  await readList('rdp-prompts', core, () => api.rdpPromptsPending(core), (v) => setRdp(core, v.questions))
  await readList('vnc-prompts', core, () => api.vncPromptsPending(core), (v) => setVnc(core, v.questions))
  await readList('console-prompts', core, () => api.consolePromptsPending(core), (v) => setConsole(core, v.questions))
  await readList('web-prompts', core, () => api.webPromptsPending(core), (v) => setWeb(core, v.questions))
  await readList('secret-prompts', core, () => api.secretPromptsPending(core), (v) => setSecrets(core, v.questions))
  await readList('approvals-ended', core, () => api.approvalsEnded(core), (v) => setEndedHolds(core, v))
  await readList('approvals', core, () => api.approvalsPending(core), (v) => setHolds(core, v))
  if (agentsFailed) throw agentsFailed.error
  await readList('sessions', core, () => api.sessionsList(core), (v) => showSessions(core, v))
  // A core that cannot list display sessions now: the event brings the list.
  await readList('display_sessions', core, () => api.displaySessions(core), (v) => setCoreDisplays(core, v)).catch(() => {})
}

/**
 * Reads again what a core that is not the active one asks (the page missed its events, or its link came up). A core
 * that cannot answer now keeps what the page showed; its next event brings it up to date.
 */
export async function reloadQueues(core: string): Promise<void> {
  try {
    await readQueues(core)
  } catch {
    // Not logged in, or the services are not up: the events bring the lists.
  }
}

/** Reads every list the events keep up to date: at the start, and again when the page missed events of the active core. */
async function readServices(): Promise<void> {
  const core = shownCore()
  // No linked core: nothing can be read.
  if (!core) return
  await readQueues(core)
  // Another core became active meanwhile: its own reading brings its lists.
  if (core !== shownCore()) return
  await readInbox()
  // `tools-status` is a state, not a change: the one that came during a gap is read again.
  await readTools()
}

/**
 * The page missed events of the core (`core-events-missed`: the link was down, or the window read too slowly): the
 * lists are read again. A list that cannot be read now keeps what it showed; its next event brings it up to date.
 */
export async function reloadServices(): Promise<void> {
  try {
    await readServices()
  } catch {
    // Not logged in, or the services are not up: the events bring the lists.
  }
}

/** The status and the counts of the inbox, once the services run (they are refused before the login). */
/** Reads which of the open incidents ask for attention; the counts alone do not say it. The last answer stays until the next. */
async function readUrgent(): Promise<void> {
  if (!services.incidents.open) {
    services.incidentsUrgent = 0
    return
  }
  const revision = services.incidents.revision
  const urgent = await api.incidentsList('open').then((l) => l.incidents.filter(needsAttention).length, () => null)
  if (revision === services.incidents.revision) services.incidentsUrgent = urgent
}

export async function readInbox(): Promise<void> {
  try {
    services.sync = await api.syncStatus()
    services.incidents = await api.incidentsCounts()
    void readUrgent()
    services.inboxRead = true
  } catch {
    // Not logged in, or the services are not up yet: the events bring the first values.
  }
}

/** The login ended: nothing of the synchronisation or the inbox is shown. */
export function resetInbox(): void {
  services.sync = null
  services.syncOpen = false
  services.incidents = { open: 0, total: 0, revision: 0 }
  services.incidentsUrgent = 0
  services.inboxRead = false
}

/** The `ask_user` questions that have left the queue (answered, timed out, the login ended) are no longer in the page. */
function forgetAnswered(): void {
  services.askInPage = services.askInPage.filter((key) => heard.web.some((q) => itemKey(q.core, q.id) === key))
}

/** The agent's request to the user on web session `name` of `core` that the user answers in the page, if one is open. */
export function askedInPage(name: string, core: string | null): WebQuestion | undefined {
  return services.webPrompts.find((q) => q.kind === 'ask_user' && q.session === name && (q.core ?? null) === core && services.askInPage.includes(itemKey(q.core, q.id)))
}

/** The user gave control of web session `name` of `core` back: the agent's request the user did in the page is answered "done". */
export async function finishAskedInPage(name: string, core: string | null): Promise<void> {
  const question = askedInPage(name, core)
  if (question) await api.webPromptAnswer(question.id, 'done', undefined, undefined, question.core)
}

/** Reads whether an installed browser is found; a failed call leaves the last answer. */
export async function readWebStatus(): Promise<void> {
  try {
    services.webStatus = await api.webStatus()
  } catch {
    // The command is not there (an older build) or failed: nothing is claimed about the browser.
  }
}

/** When the hold is refused by itself, on this page's clock (performance.now()), for ui/TimeLeft.vue. */
export const heldUntil = (h: Held): number => h.received + h.view.remaining_ms
