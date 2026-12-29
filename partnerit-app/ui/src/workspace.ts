// The open terminals, desktop views and views of the window (Audit, Incidents, Issues, Systems) and which one is shown. Every tab keeps the core it was opened on
// (`tabCore`), whichever core is active later: what it does goes to that core, and it matches only that core's agent
// or session.
import { computed, markRaw, reactive, watch } from 'vue'
import { rememberAgentChoice } from './agent-clis'
import { api, asApiError, shownCore, tabWindowsApi, type AgentCli, type AgentStartRequest, type OpenRequest } from './api'
import { DesktopSession } from './desktop-session'
import { PowerShellSession } from './powershell-session'
import { finishAskedInPage, forgetEnded, services, sessionOf, userHasControl, type ControlKind, type DesktopKind } from './services'
import { TerminalSession, type Opener } from './terminal-session'
import { controlOf } from './session-control'
import { delegated, heldByPerson, personApi, personRow, personTypes, type SshOpen, type TerminalKind } from './person-sessions'
import { app } from './state'
import { endAttempt, followAttempt, startAttempt, type ConnectAttempt } from './connect-attempt'
import { has } from './features'
import { arrangement, companionOf, inPair, MIN_VIEW_WIDTH, MIN_WIDTH, partnerIn, shownOf, stripOrder, swapped, type Direction, type Pair, type Room, type Widths } from './split'
import { cleanTabName } from './session-title'
import { reordered } from './tab-window-rules'
import { forgetTab, placedTab } from './tab-windows'
import { undeliveredCloses } from './undelivered-closes'

export interface Tab {
  key: number
  session: TerminalSession
  /** Set for the tab of an agent launch: its CLI. */
  agent?: AgentCli
  /** Set for an agent tab opened again on a launch that ran on without one (agent-reopen.ts): its terminal, known
   *  before the session has started. */
  reopened?: string
  /** Set for the view of an agent's SSH session or console: the session's name. */
  view?: string
  /** What `view` and `person` name: an SSH session, or a device's console (Telnet or a serial port). */
  of?: TerminalKind
  /** Set for the person's own SSH session (design direct-connect.md 6.2): its name once the core named it, and the host
   *  it was opened to. Reactive: the name arrives after the tab is made. */
  person?: PersonTab
}

export interface PersonTab {
  name: string | null
  host: string
  /** The attempt this tab was opened with, also after it ended (connect-attempt.ts): its bar shows the login and stops it. */
  attempt?: ConnectAttempt | null
  /** Opens the Connect dialog again with what was typed (never a password: the dialog has none). */
  back?: () => void
}

/**
 * A tab that shows an RDP or VNC session's desktop (the sessions panel's "Show"), a web session's page
 * (WebPanel.vue), or a display session (DisplayPanel.vue: opened by the place event of `display_open` and
 * `display_move`, display.ts). It is kept in its own list
 * beside the terminal tabs, so everything that works with terminals keeps its type; the two lists share the key counter
 * and the selection, and the tab strip shows them together in the order they were opened (by key).
 */
export interface DesktopTab {
  key: number
  desktop: DesktopSession
  /** The kind of the session: an RDP and a VNC session may share a name, and each kind has its own commands. */
  kind: DesktopKind
  /** The session's name. */
  name: string
  /** An RDP session's PowerShell, shown in the same tab in place of the desktop (PowerShellPanel.vue). */
  powershell?: PowerShellSession
  /** How many times the tab got a new view (`renewDesktop`): its panel is mounted again for each. */
  renewed?: number
}

/** The commands that take and give back the control of a desktop session, per kind. A display session has none: the
 * person's input always reaches it. */
const CONTROL: Record<ControlKind, { pause: (name: string, core?: string | null) => Promise<void>; resume: (name: string, core?: string | null) => Promise<void> }> = {
  rdp: { pause: api.rdpSessionPause, resume: api.rdpSessionResume },
  vnc: { pause: api.vncSessionPause, resume: api.vncSessionResume },
  web: { pause: api.webSessionPause, resume: api.webSessionResume },
}

/** The same for the sessions that are a terminal, with the command that gives the terminal to a tab. */
const TERMINAL: Record<TerminalKind, { view: (name: string, core?: string | null) => Promise<{ terminal: string; cols: number; rows: number }>; pause: (name: string, core?: string | null) => Promise<void>; resume: (name: string, core?: string | null) => Promise<void> }> = {
  ssh: { view: api.sessionView, pause: api.sessionPause, resume: api.sessionResume },
  console: { view: api.consoleSessionView, pause: api.consoleSessionPause, resume: api.consoleSessionResume },
}
/** The kind of the session a terminal tab shows. */
export const terminalKind = (tab: Tab): TerminalKind => tab.of ?? 'ssh'

export type AnyTab = Tab | DesktopTab

/** The views that open as a tab of their own (job-x3ac, owner 2026-12-21: over the terminals they looked like a tab
 *  anyway, so their own Close was not where a person looked for it). */
export type ViewName = 'audit' | 'incidents' | 'issues' | 'kb'

/**
 * The tab of a view. One per view in the window: a view shows the core in use and keeps its own filters, so a link to it
 * (an audit of one conversation, the issues of a system) shows the same tab filtered anew. Closing it ends nothing and
 * asks nothing; it is not kept when the window closes. Kept in a list of its own, so everything that works with terminals
 * and desktops keeps its type: the strip shows the three lists together, in the order they were opened (by key).
 */
export interface ViewTab {
  key: number
  page: ViewName
}

/** Anything the tab strip shows. */
export type StripTab = AnyTab | ViewTab

export const isViewTab = (tab: StripTab): tab is ViewTab => 'page' in tab

export const isDesktop = (tab: AnyTab): tab is DesktopTab => 'desktop' in tab

/** The core a tab belongs to (its id on the list of cores). */
export const tabCore = (tab: AnyTab): string | null => (isDesktop(tab) ? tab.desktop.core : tab.session.core)

/**
 * Whether a tab belongs to a core that is not the active one: its terminal or picture goes on, but the lists that tell
 * its agent's guard, its session's control and its end are the active core's, so the tab says where its core is
 * instead (CoreElsewhere.vue). Reactive through the application's state.
 */
export const elsewhere = (core: string | null): boolean => core !== (app.state?.active_core ?? null)

// Tabs are `markRaw`, so the reactive array keeps their identity and types; only the list and the choice are tracked.
export const workspace = reactive({
  tabs: [] as Tab[],
  desktops: [] as DesktopTab[],
  views: [] as ViewTab[],
  activeKey: null as number | null,
}) as { tabs: Tab[]; desktops: DesktopTab[]; views: ViewTab[]; activeKey: number | null }

let nextKey = 1

/** Where the person put the tabs of the strip; empty while they stand as they were opened. A tab opened later has a higher
 *  number than any place here, so it comes at the end. */
const places = reactive(new Map<number, number>())
const placeOf = (key: number): number => places.get(key) ?? key

/** Every terminal and desktop tab in the order of the strip (the views' tabs are left out). */
export function stripTabs(): AnyTab[] {
  return [...workspace.tabs, ...workspace.desktops].sort((a, b) => placeOf(a.key) - placeOf(b.key))
}

/** Every tab the strip shows, the views' tabs too, in its order: as opened or as put, the two of a pair side by side. */
export function allTabs(): StripTab[] {
  return stripOrder([...workspace.tabs, ...workspace.desktops, ...workspace.views], split.pair, placeOf)
}

/** Puts a tab before the one at `index` of the strip (its length: at the end); the two of a pair go together. */
export function putTab(key: number, index: number): void {
  const order = allTabs().map((t) => t.key)
  const next = reordered(order, inPair(split.pair, key) ? [split.pair!.first, split.pair!.second] : [key], index)
  places.clear()
  next.forEach((k, i) => places.set(k, i + 1))
}
/** One place to the start or the end; false when there is none that way. */
export function canShift(key: number, step: 1 | -1): boolean {
  const order = allTabs().map((t) => t.key)
  const mine = inPair(split.pair, key) ? [split.pair!.first, split.pair!.second] : [key]
  return step < 0 ? !mine.includes(order[0]) : !mine.includes(order[order.length - 1])
}
export function shiftTab(key: number, step: 1 | -1): void {
  if (!canShift(key, step)) return
  const order = allTabs().map((t) => t.key)
  const pair = inPair(split.pair, key)
  const at = pair ? Math.min(order.indexOf(split.pair!.first), order.indexOf(split.pair!.second)) : order.indexOf(key)
  // Past a pair in one step: its two tabs stay together.
  const beside = order[step < 0 ? at - 1 : at + (pair ? 2 : 1)]
  const width = inPair(split.pair, beside) ? 2 : 1
  putTab(key, step < 0 ? at - width : at + (pair ? 2 : 1) + width)
}

// ---- two tabs shown together (split.ts has the rules)

/** The views that can stand in a pane. */
const IN_PANES: readonly ViewName[] = ['audit', 'incidents']
/** A view's layout follows its pane by container queries: without them it is shown alone. */
export const canPair = (tab: StripTab): boolean => !isViewTab(tab) || (has('containerQueries') && IN_PANES.includes(tab.page))
/** The tabs that can be one of two, in the order of the strip. */
export const paneTabs = (): StripTab[] => allTabs().filter(canPair)
/** The least width of the tab's pane, in rem. */
const leastWidth = (key: number | null): number => (workspace.views.some((v) => v.key === key) ? MIN_VIEW_WIDTH : MIN_WIDTH)
export const widthsOf = (pair: Pair | null): Widths => [leastWidth(pair?.first ?? null), leastWidth(pair?.second ?? null)]

/** The pair and how it is laid out; only in this window and until it closes, as the tabs themselves. */
export const split = reactive({
  pair: null as Pair | null,
  /** What the person chose; `splitLayout` says what there is room for. */
  direction: 'columns' as Direction,
  /** The share of the first pane, as the person set it. */
  share: 0.5,
  /** The size of the work area (TerminalWorkspace.vue measures it). */
  room: null as Room | null,
  /** Why two tabs were asked for and are not on screen; `at` tells one time from the next (TerminalWorkspace.vue says it). */
  refused: null as { why: 'alone' | 'room'; at: number } | null,
  /** The pair that ended last: the same two tabs come back as they were. */
  last: null as (Pair & { share: number }) | null,
})

/** How the pair is laid out in the room there is; `one`: only the selected tab of it fits. */
export const splitLayout = computed(() => arrangement(split.direction, split.room, widthsOf(split.pair)))
/** The tabs on screen, in their order there: one, or the two of a pair. */
export const shownKeys = computed(() => shownOf(split.pair, workspace.activeKey, splitLayout.value))
export const isShown = (key: number): boolean => shownKeys.value.includes(key)
/** Two panes are on screen. */
export const twoShown = (): boolean => shownKeys.value.length === 2
/** The other tab of the pair of `key`, whether it is on screen or not. */
export const partnerOf = (key: number | null): StripTab | undefined => allTabs().find((t) => t.key === partnerIn(split.pair, key))

/** The views on screen: the one shown alone, or those of the two panes. Which of the panes is worked in, `activeView` says. */
export const shownViews = computed<ViewName[]>(() => workspace.views.filter((v) => isShown(v.key)).map((v) => v.page))
/** The tab whose pane an element is in, or null. */
export const paneKeyOf = (el: Element | null | undefined): number | null => Number(el?.closest('.term-panel, .view-pane')?.id.replace('panel-', '')) || null

/** The tabs that can be one of two in the order they were shown, the last one first. */
const recent: number[] = []
watch(
  () => workspace.activeKey,
  (key) => {
    const view = workspace.views.find((v) => v.key === key)
    if (key === null || (view && !canPair(view))) return
    if (recent.includes(key)) recent.splice(recent.indexOf(key), 1)
    recent.unshift(key)
  },
  { flush: 'sync' },
)

/** The tab that another one is put beside: the selected one, or, when that is shown alone always, the one shown last. */
export function paneTab(): StripTab | undefined {
  const tabs = paneTabs()
  return tabs.find((t) => t.key === workspace.activeKey) ?? tabs.find((t) => t.key === recent.find((k) => tabs.some((x) => x.key === k)))
}

/** The tab that the shortcut would put beside the one shown. */
export function companion(): StripTab | undefined {
  const tab = paneTab()
  const tabs = paneTabs()
  const key = tab ? companionOf(tab.key, recent, tabs.map((t) => t.key)) : null
  return tabs.find((t) => t.key === key)
}

/** Shows `key` beside `base`, which keeps its place at the start and the keyboard: what is typed goes on where it went. */
export function showBeside(key: number, base = paneTab()?.key): void {
  if (base === undefined || base === key || ![base, key].every((k) => paneTabs().some((t) => t.key === k))) return
  const back = split.last && inPair(split.last, key) && inPair(split.last, base) ? split.last : null
  split.pair = back ? { first: back.first, second: back.second } : { first: base, second: key }
  split.share = back?.share ?? 0.5
  workspace.activeKey = base
  if (splitLayout.value === 'one') refuse('room')
}
/** Shows two tabs together in this order; the keyboard goes to `active`. */
export function showPair(first: number, second: number, active: number): void {
  if (first === second || ![first, second].every((k) => paneTabs().some((t) => t.key === k))) return
  const same = inPair(split.pair, first) && inPair(split.pair, second)
  if (!same) split.share = 0.5
  else if (split.pair!.first !== first) split.share = 1 - split.share
  split.pair = { first, second }
  workspace.activeKey = active
}
let refusals = 0
const refuse = (why: 'alone' | 'room') => (split.refused = { why, at: ++refusals })

/** The shortcut: two tabs together, or, when they are, the one that is worked in alone. A pair that waits comes back. */
export function toggleSplit(): void {
  const tab = paneTab()
  if (inPair(split.pair, workspace.activeKey)) return leaveSplit()
  if (tab && inPair(split.pair, tab.key)) return activate(tab.key)
  const other = companion()
  if (!tab || !other) return void refuse('alone')
  showBeside(other.key, tab.key)
}

export function swapPanes(): void {
  if (!split.pair) return
  split.pair = swapped(split.pair)
  split.share = 1 - split.share
}

/** Ends the pair: `key`, or the tab that is worked in, is shown alone; the other goes on in its tab. */
export function leaveSplit(key?: number): void {
  if (!split.pair) return
  split.last = { ...split.pair, share: split.share }
  if (key !== undefined && inPair(split.pair, key)) workspace.activeKey = key
  // The other one was on screen until now: the shortcut brings it back.
  const other = partnerIn(split.pair, recent[0])
  if (other !== null) recent.splice(0, recent.length, recent[0], other, ...recent.slice(1).filter((k) => k !== other))
  split.pair = null
}

/** A tab that is closed ends its pair. The tab that takes its place on screen: the other of the pair, or null. */
function closeInPair(key: number): number | null {
  const other = partnerIn(split.pair, key)
  if (split.last && inPair(split.last, key)) split.last = null
  if (other !== null) {
    // The other one comes to the front before the pair ends: it is on screen all the time.
    if (workspace.activeKey === key) workspace.activeKey = other
    split.pair = null
  }
  return other
}

// ---- the names a person gives to tabs
// Like the pair above, plain data by the tab's key, of this page alone: every window of the application is a page of its
// own, so a tab that moves to another window takes its name along as a value.

/** The tab whose name the person is changing now (TabNameField.vue). */
export const naming = reactive({ key: null as number | null })
/** By the tab's key. Only in this window: a name goes to no agent, no record and no server. */
const names = reactive(new Map<number, string>())
/** The name the person gave the tab, or null: the tab then has its automatic one (tab-name.ts). */
export const nameOf = (tab: { key: number }): string | null => names.get(tab.key) ?? null
/** Names a tab; an empty name takes it back to the automatic one. */
export function nameTab(key: number, raw: string): void {
  const name = cleanTabName(raw)
  const tab = stripTabs().find((t) => t.key === key)
  if (name && tab) names.set(key, name)
  else names.delete(key)
  // The name goes along when the tab changes windows.
  const id = tab && placedId(tab)
  if (id) void tabWindowsApi.setName(id, name || null).catch(() => {})
}

// ---- tabs in windows of their own (tab-moves.ts)

/** The window process's names of the tabs this window took, by the tab's key: a tab that is still starting here has no
 *  terminal to be found by. */
const taken = new Map<number, string>()
/** The name by which the window process knows the tab; undefined for a tab that never changed windows. */
export function placedId(tab: AnyTab): string | undefined {
  const known = taken.get(tab.key)
  if (known) return known
  const core = tabCore(tab)
  if (isDesktop(tab)) return tab.kind === 'display' ? undefined : placedTab(core, { kind: tab.kind, session: tab.name })?.id
  return tab.session.id ? placedTab(core, { terminal: tab.session.id })?.id : undefined
}
/** The tab of this window that the window process names `id`. */
export const tabPlaced = (id: string): AnyTab | undefined => stripTabs().find((t) => placedId(t) === id)
/** Notes that this window took the tab: its name goes with it, and its place in the strip. */
export function noteTaken(tab: AnyTab, placed: { id: string; tab: { name?: string | null } }, index: number | null): void {
  taken.set(tab.key, placed.id)
  const name = cleanTabName(placed.tab.name ?? '')
  if (name) names.set(tab.key, name)
  if (index !== null) putTab(tab.key, index)
}

/** Takes a tab out of this window. What it showed is not closed here. */
function removeTab(tab: AnyTab): void {
  const at = allTabs().indexOf(tab)
  const other = closeInPair(tab.key)
  if (isDesktop(tab)) workspace.desktops.splice(workspace.desktops.indexOf(tab), 1)
  else workspace.tabs.splice(workspace.tabs.indexOf(tab), 1)
  names.delete(tab.key)
  places.delete(tab.key)
  taken.delete(tab.key)
  if (naming.key === tab.key) naming.key = null
  if (workspace.activeKey === tab.key) workspace.activeKey = other ?? nextAfter(at)
}

/** The tab is in another window now: it goes from here, and its terminal or session runs on. */
export async function releaseTab(tab: AnyTab): Promise<void> {
  removeTab(tab)
  if (isDesktop(tab)) {
    tab.powershell?.dispose()
    return tab.desktop.dispose()
  }
  // What the person typed last still goes to the terminal (the window process lets it in for a moment).
  await tab.session.sent()
  await tab.session.detach()
}

/** The tab of a view, if it is open. */
export const viewTabOf = (page: ViewName): ViewTab | undefined => workspace.views.find((v) => v.page === page)

/** The view that is worked in: shown alone, or in the pane of the selected tab. Null: a terminal, a desktop or the start screen.
 *  Which views are on screen, `shownViews` says. */
export function activeView(): ViewName | null {
  return workspace.views.find((v) => v.key === workspace.activeKey)?.page ?? null
}

/** Shows the tab of a view, opened at the end of the strip when it is not open yet. */
export function openViewTab(page: ViewName): ViewTab {
  const existing = viewTabOf(page)
  if (existing) {
    workspace.activeKey = existing.key
    return existing
  }
  const key = nextKey++
  const tab: ViewTab = markRaw({ key, page })
  workspace.views.push(tab)
  workspace.activeKey = key
  return tab
}

/** The tab that takes the place of a tab that goes: the one after it in the strip, else the one before it. */
function nextAfter(place: number): number | null {
  const rest = allTabs()
  return rest[Math.min(place, rest.length - 1)]?.key ?? null
}

/** Closes the tab of a view: nothing ends and nothing is asked; the view keeps its filters for the next time. */
export function closeViewTab(key: number): void {
  const at = workspace.views.findIndex((v) => v.key === key)
  if (at < 0) return
  const place = allTabs().findIndex((t) => t.key === key)
  closeInPair(key)
  workspace.views.splice(at, 1)
  places.delete(key)
  if (workspace.activeKey === key) workspace.activeKey = nextAfter(place)
}

/**
 * A tab that shows an RDP or VNC session's desktop. What the user does in it reaches the session only while the user
 * has control (the session is paused for the agents); closing the tab leaves the session as it is. One view per
 * session: an open one is shown again. When its session has ended and another one has its name by now (they are named
 * after the host), the tab gets a view of that one: the old view shows nothing any more (job-2g4o).
 */
export function openDesktopTab(name: string, kind: DesktopKind = 'rdp', core: string | null = shownCore()): DesktopTab {
  const existing = workspace.desktops.find((d) => d.name === name && d.kind === kind && d.desktop.core === core)
  if (existing) {
    workspace.activeKey = existing.key
    // A display session's tab says why its view ended and offers the new one itself (DisplayStage.vue).
    const old = kind !== 'display' && existing.desktop.over && sessionOf(name, kind, core)?.state !== 'ENDED'
    return old ? renewDesktop(existing) : existing
  }
  const key = nextKey++
  const desktop = new DesktopSession(name, kind, core)
  // A display session takes the person's input at any time (the core applies the input of its own view).
  desktop.inputAllowed = kind === 'display' ? () => true : () => userHasControl(sessionOf(name, kind, core))
  const tab: DesktopTab = markRaw({ key, desktop, kind, name, ...(kind === 'rdp' ? { powershell: new PowerShellSession(name, core) } : {}) })
  workspace.desktops.push(tab)
  workspace.activeKey = key
  return tab
}

/** The PowerShell of an RDP session in its tab; `start` also asks whether to start it. */
export function openPowerShell(name: string, core: string | null, start = false): void {
  const { powershell } = openDesktopTab(name, 'rdp', core)
  if (!powershell) return
  powershell.state.shown = true
  if (start) powershell.state.asking = true
}

/** The tab of display session `name` of `core`, if it is open. */
export function displayTab(name: string, core: string | null): DesktopTab | undefined {
  return workspace.desktops.find((d) => d.kind === 'display' && d.name === name && d.desktop.core === core)
}

/**
 * A tab gets a new view of its session in the same place of the strip: a display's, which could not be opened while the
 * Windows session was disconnected, once it is back; a desktop's or a page's, whose session ended, for the next one.
 */
export function renewDesktop(tab: DesktopTab): DesktopTab {
  const at = workspace.desktops.indexOf(tab)
  if (at < 0) return tab
  const desktop = new DesktopSession(tab.name, tab.kind, tab.desktop.core)
  desktop.inputAllowed = tab.desktop.inputAllowed
  const renewed: DesktopTab = markRaw({ ...tab, desktop, renewed: (tab.renewed ?? 0) + 1 })
  workspace.desktops.splice(at, 1, renewed)
  void tab.desktop.dispose()
  return renewed
}

/** The desktop tab that is selected, if any: of two panes, the one that is worked in. */
export function activeDesktop(): DesktopTab | undefined {
  return workspace.desktops.find((t) => t.key === workspace.activeKey)
}

/** The session row of a desktop tab, while it exists (a display session has none: see `displayOf`). */
export const sessionOfTab = (tab: DesktopTab) => (tab.kind === 'display' ? undefined : sessionOf(tab.name, tab.kind, tab.desktop.core))

/** The user takes control of the session: the agents are paused until the user gives it back. */
export async function takeControl(tab: DesktopTab): Promise<void> {
  if (tab.kind === 'display') return
  tab.desktop.state.problem = null
  try {
    await CONTROL[tab.kind].pause(tab.name, tab.desktop.core)
  } catch (e) {
    tab.desktop.state.problem = asApiError(e)
  }
}

/**
 * The user gives control back to the agents; keys and buttons still pressed are released first. On a web session whose
 * agent asked the user for something that the user did in the page (`ask_user`), giving control back is the answer
 * "done": the agent's call returns (web_prompts.rs: the page hands control back first, then answers).
 */
export async function giveBackControl(tab: DesktopTab): Promise<void> {
  if (tab.kind === 'display') return
  tab.desktop.state.problem = null
  tab.desktop.releaseAll()
  try {
    await CONTROL[tab.kind].resume(tab.name, tab.desktop.core)
    if (tab.kind === 'web') await finishAskedInPage(tab.name, tab.desktop.core)
  } catch (e) {
    tab.desktop.state.problem = asApiError(e)
  }
}

/**
 * The name of the session whose control a terminal tab can take or give back, or null. Only two tabs show such a
 * session: the view of an agent's SSH session (`view`), and the person's own session while an agent has it. The person's
 * own terminal, a shell and an agent's CLI have none, so the shortcut's key goes to the program there.
 */
function controlledSession(tab: Tab | undefined): string | null {
  const name = tab?.view ?? tab?.person?.name
  if (!tab || !name || tab.session.state.status !== 'running' || elsewhere(tab.session.core)) return null
  const row = sessionOf(name, terminalKind(tab), tab.session.core)
  return row && !heldByPerson(row) && controlOf(row).who !== 'none' ? name : null
}

/** The person takes (or gives back) the control of the session a terminal tab shows; the terminal gets the keyboard. */
export async function setTerminalControl(tab: Tab, take: boolean): Promise<void> {
  const name = controlledSession(tab)
  if (!name) return
  tab.session.state.problem = null
  try {
    await TERMINAL[terminalKind(tab)][take ? 'pause' : 'resume'](name, tab.session.core)
    if (workspace.activeKey === tab.key) tab.session.focus()
  } catch (e) {
    tab.session.state.problem = asApiError(e)
  }
}

const activeTerminal = () => workspace.tabs.find((t) => t.key === workspace.activeKey)

/** Whether the shown tab is a session whose control can change hands (the control shortcut works there). */
export function desktopControllable(): boolean {
  if (controlledSession(activeTerminal())) return true
  const tab = activeDesktop()
  // A person's session in the person's custody has nobody to give control to.
  return Boolean(tab && tab.desktop.state.status === 'running' && sessionOfTab(tab) && !heldByPerson(sessionOfTab(tab)))
}

/** Takes or gives back control of the session that is shown (the shortcut). */
export function toggleDesktopControl(): void {
  const terminal = activeTerminal()
  const name = controlledSession(terminal)
  if (terminal && name) return void setTerminalControl(terminal, !sessionOf(name, terminalKind(terminal), terminal.session.core)?.paused)
  const tab = activeDesktop()
  if (!tab || !desktopControllable()) return
  // Either way the desktop keeps (or gets) the keyboard: typing goes on there once the user has control.
  void (userHasControl(sessionOfTab(tab)) ? giveBackControl(tab) : takeControl(tab)).then(() => {
    if (activeDesktop() === tab && !tab.desktop.state.problem) tab.desktop.focus()
  })
}

export function openTab(request: Omit<OpenRequest, 'cols' | 'rows'> = {}): Tab {
  const key = nextKey++
  const tab: Tab = markRaw({ key, session: new TerminalSession(request) })
  workspace.tabs.push(tab)
  workspace.activeKey = key
  return tab
}

/**
 * A shell tab on `core` (its id on the list of cores; null: the active core) whose terminal `opener` opens: the update of
 * a core types its command into such a tab (update-actions.ts).
 */
export function openTabOn(core: string | null, opener: Opener): Tab {
  const key = nextKey++
  const tab: Tab = markRaw({ key, session: new TerminalSession(opener, core) })
  workspace.tabs.push(tab)
  workspace.activeKey = key
  return tab
}

/**
 * A tab whose terminal runs an agent CLI, guarded by the application. `start` makes the launch (by default the page's
 * `agent_start`, with the workspace and the issue in `more`); closing the tab ends the launch in Rust.
 */
export function openAgentTab(
  cli: AgentCli,
  directory: string,
  start: (cols: number, rows: number) => Promise<{ terminal: string }> = (cols, rows) => api.agentStart({ cli, directory, cols, rows, ...more }),
  more: Pick<AgentStartRequest, 'workspace' | 'issue'> = {},
): Tab {
  const key = nextKey++
  const core = shownCore()
  const opener = async (cols: number, rows: number) => {
    const id = (await start(cols, rows)).terminal
    // The start was accepted: it is the choice that this core offers next time, also after a restart.
    void rememberAgentChoice(core, cli, directory)
    return { id }
  }
  const tab: Tab = markRaw({ key, session: new TerminalSession(opener), agent: cli })
  workspace.tabs.push(tab)
  workspace.activeKey = key
  return tab
}

/**
 * A tab on the terminal of agent launch `terminal` that runs in `core` with no tab (agent-reopen.ts): the window was
 * closed and opened again. It is an agent's tab like the one its start made: the guard bar, the approvals and closing it
 * (which ends the launch) work the same. `opener` sizes the terminal and returns its id.
 */
export function openRunningAgentTab(cli: AgentCli, terminal: string, core: string | null, opener: (cols: number, rows: number) => Promise<{ id: string }>): Tab {
  const key = nextKey++
  const tab: Tab = markRaw({ key, session: new TerminalSession(opener, core), agent: cli, reopened: terminal })
  workspace.tabs.push(tab)
  workspace.activeKey = key
  return tab
}

/** The tab of agent terminal `terminal` on `core`, also one that is still opening it again (`reopened`). */
export function agentTabFor(terminal: string, core: string | null): Tab | undefined {
  return workspace.tabs.find((t) => (t.session.id === terminal || t.reopened === terminal) && t.session.core === core)
}

/**
 * Removes a tab whose terminal could not be shown, leaving the terminal in the core alone: not the person's close, so
 * an agent's launch goes on (agent-reopen.ts drops a tab it could not open again).
 */
export async function dropTab(tab: Tab): Promise<void> {
  if (!workspace.tabs.includes(tab)) return
  const id = placedId(tab)
  removeTab(tab)
  if (id) void forgetTab(id).catch(() => {})
  await tab.session.detach()
}

/**
 * A tab that shows the terminal of an SSH session or a console (the sessions panel's "Show"). What is typed in it reaches the session
 * only while the user has paused the session; closing the tab leaves the session as it is. One view per session: an
 * open one is shown again.
 */
export function openSessionTab(name: string, kind: TerminalKind = 'ssh', core: string | null = shownCore()): Tab {
  const existing = workspace.tabs.find((t) => t.view === name && terminalKind(t) === kind && t.session.core === core)
  if (existing) {
    workspace.activeKey = existing.key
    return existing
  }
  const key = nextKey++
  const opener = async () => {
    const v = await TERMINAL[kind].view(name, core)
    return { id: v.terminal, size: { cols: v.cols, rows: v.rows } }
  }
  const session = new TerminalSession(opener, core)
  const tab: Tab = markRaw({ key, session, view: name, of: kind })
  // Typed text is sent only while the session is paused by the user.
  session.inputAllowed = () => Boolean(sessionOf(name, kind, core)?.paused)
  session.term.options.disableStdin = true
  workspace.tabs.push(tab)
  workspace.activeKey = key
  return tab
}

/**
 * The tab of the person's own SSH session (`user_ssh_open`, design direct-connect.md 6.2): an interactive terminal that
 * follows the window's size, opened on `core`. What the person types reaches the session while the person holds it or
 * has paused the conversation it was handed to; the core refuses it otherwise as well. Closing the tab leaves the
 * session with the core (owner's decision 6); the person ends it with Disconnect.
 */
export function openPersonTerminal(open: SshOpen, host: string, core: string | null, back?: () => void): Tab {
  const key = nextKey++
  const person: PersonTab = reactive({ name: null, host, attempt: null, back })
  const opener = async (cols: number, rows: number) => {
    const a = startAttempt('ssh', core, host)
    person.attempt = a
    try {
      const r = await personApi.sshOpen({ ...open, attempt: a.id }, cols, rows, core)
      person.name = a.session = r.session
      followAttempt(a)
      return { id: r.terminal }
    } catch (e) {
      endAttempt(a, 'ended')
      throw e
    }
  }
  const session = new TerminalSession(opener, core)
  session.inputAllowed = () => {
    const row = personRow('ssh', person.name, core)
    return !row || personTypes(row)
  }
  session.sizeFrozen = () => delegated(personRow('ssh', person.name, core))
  const tab: Tab = markRaw({ key, session, person })
  workspace.tabs.push(tab)
  workspace.activeKey = key
  return tab
}

/** The terminal of the person's own SSH session or console: shown again (the Sessions panel's Show, after the window was closed),
 *  or a console that the Connect dialog has just opened. */
export function openPersonView(name: string, host: string, core: string | null, kind: TerminalKind = 'ssh'): Tab {
  const existing = personTabOf(kind, name, core) as Tab | undefined
  if (existing) {
    workspace.activeKey = existing.key
    return existing
  }
  const key = nextKey++
  const person = reactive({ name: name as string | null, host })
  // The person's own session follows the window's size, so the view's fixed size is not kept.
  const opener = async () => ({ id: (await TERMINAL[kind].view(name, core)).terminal })
  const session = new TerminalSession(opener, core)
  session.inputAllowed = () => personTypes(personRow(kind, name, core))
  session.sizeFrozen = () => delegated(personRow(kind, name, core))
  const tab: Tab = markRaw({ key, session, person, of: kind })
  workspace.tabs.push(tab)
  workspace.activeKey = key
  return tab
}

/** The tab of the person's own session `name` of `kind` on `core`, if it is open. */
export function personTabOf(kind: string, name: string, core: string | null): AnyTab | undefined {
  if (kind === 'ssh' || kind === 'console') return workspace.tabs.find((t) => (t.person?.name === name || t.view === name) && terminalKind(t) === kind && t.session.core === core)
  return workspace.desktops.find((d) => d.kind === kind && d.name === name && d.desktop.core === core)
}

export async function closeTab(key: number, opts: { moved?: boolean } = {}): Promise<void> {
  if (workspace.views.some((v) => v.key === key)) return closeViewTab(key)
  const strip = stripTabs()
  const closing = strip.find((t) => t.key === key)
  if (!closing) return
  const id = placedId(closing)
  // A display tab the person closed: the window forgets that the session is shown in a tab (`display_places`). A tab
  // closed because its session moved to a separate window says nothing: the window knows that already.
  if (isDesktop(closing) && closing.kind === 'display' && !opts.moved) void api.displayTabClosed(closing.name, closing.desktop.core).catch(() => {})
  removeTab(closing)
  if (!isDesktop(closing) && closing.session.id) forgetEnded(closing.session.id, closing.session.core)
  if (isDesktop(closing)) closing.powershell?.dispose()
  const terminal = isDesktop(closing) ? null : closing.session.id
  await (isDesktop(closing) ? closing.desktop.dispose() : closing.session.dispose())
  // After the close itself: a window without tabs is closed, and a close that did not reach the core is the main window's to
  // send again.
  if (id) await forgetTab(id, Boolean(terminal && undeliveredCloses(tabCore(closing) ?? '').includes(terminal))).catch(() => {})
}

export function activate(key: number): void {
  workspace.activeKey = key
}

/** The tab whose terminal is `terminal` on `core`, if it is open. */
export function tabOfTerminal(terminal: string, core: string | null): Tab | undefined {
  return workspace.tabs.find((t) => t.session.id === terminal && t.session.core === core)
}

/** The same for a drawing: a tab's terminal has no id before it starts, and only the state says when it has (reactive). */
export function startedTabOf(terminal: string, core: string | null): Tab | undefined {
  return workspace.tabs.find((t) => t.session.state.status !== 'starting' && t.session.id === terminal && t.session.core === core)
}

/** The terminal tab that is selected, if any: of two panes, the one that is worked in. */
export function activeTab(): Tab | undefined {
  return workspace.tabs.find((t) => t.key === workspace.activeKey)
}

/** The tab has a terminal whose text can be searched: any kind of it, also after its program has ended. */
export const canSearch = (tab: AnyTab | undefined): tab is Tab => Boolean(tab && !isDesktop(tab) && tab.session.host && tab.session.state.status !== 'error')

/** Opens the search of a terminal, or of the one that is worked in. While a question of its ssh waits over it, the question
 *  has the keyboard. */
export function searchTerminal(tab: AnyTab | undefined = activeTab()): void {
  if (!canSearch(tab)) return
  if (tab.session.keyboardTo?.()) tab.session.focus()
  else tab.session.search.open()
}

/**
 * Gives the keyboard to the terminal or the desktop that is shown (the place focus goes back to when an overlay
 * closes); with no tab open, to the first button of the start screen.
 */
export function focusActiveTerminal(): boolean {
  // A view's tab: its heading, where the view's own keyboard starts.
  const page = activeView()
  if (page) {
    const heading = document.getElementById(`${page}-title`)
    heading?.focus()
    return Boolean(heading)
  }
  const desktop = activeDesktop()
  if (desktop) {
    if (desktop.desktop.state.status === 'error') return false
    desktop.desktop.focus()
    return true
  }
  const tab = activeTab()
  if (!tab) {
    const start = document.querySelector<HTMLElement>('[data-testid=start-screen] [data-start]')
    start?.focus()
    return Boolean(start)
  }
  if (tab.session.state.status === 'error') return false
  tab.session.focus()
  return true
}

/** Shows the next (or previous) tab of the strip, wrapping around. */
export function activateNeighbour(step: 1 | -1): StripTab | undefined {
  const strip = allTabs()
  const n = strip.length
  if (!n) return undefined
  const i = strip.findIndex((t) => t.key === workspace.activeKey)
  const tab = strip[(Math.max(i, 0) + step + n) % n]
  workspace.activeKey = tab.key
  return tab
}

/** The login ended: the terminals and the views are gone in Rust, so drop them without waiting for answers. */
export async function resetWorkspace(): Promise<void> {
  const tabs = workspace.tabs.splice(0)
  const desktops = workspace.desktops.splice(0)
  for (const d of desktops) d.powershell?.dispose()
  workspace.views.splice(0)
  workspace.activeKey = null
  split.pair = split.last = split.refused = naming.key = null
  names.clear()
  places.clear()
  taken.clear()
  services.ended.splice(0)
  // Not the person's close: nothing of it is sent again after a gap in a core's link (undelivered-closes.ts).
  await Promise.all([...tabs.map((t) => t.session.dispose(false).catch(() => {})), ...desktops.map((d) => d.desktop.dispose().catch(() => {}))])
}
