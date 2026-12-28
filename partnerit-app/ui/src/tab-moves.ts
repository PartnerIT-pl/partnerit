// Moving tabs between windows, for the page: what goes with a tab, how a window builds a tab it gets and lets one go
// (`followTabs`, tab-windows.ts), and what the windows ask of each other. src-tauri/src/tab_windows.rs decides which window has
// a tab; nothing here ends a terminal or a session.
//
// The windows ask each other through two events of the page's own (`ASK_EVENT`, `MAIN_EVENT`), which carry a tab's id or the
// name of a view and nothing else:
//   - the main window asks for a tab to be shown in its window, or to be brought back;
//   - a window of tabs has no panels, views or new tabs. What opens one there opens it in the main window, which comes forward.
import { emit, listen, type UnlistenFn } from '@tauri-apps/api/event'
import type { ComposerTranslation } from 'vue-i18n'
import { agentTitle, namedWithAddress } from './session-title'
import { reopenOpener } from './agent-reopen'
import { api, asApiError, tabWindowsApi, TAB_CLOSE_EVENT, type PlacedTab, type TabData } from './api'
import type { AuditPreset } from './audit'
import { isRunning } from './connect-attempt'
import { reactive } from 'vue'
import { announce, notify } from './notify'
import type { Side, View } from './panels'
import { agentsFor, services, sessionOf } from './services'
import { tabTitle } from './tab-name'
import { stuck, tabAbout } from './tab-window-rules'
import { followTabs, tabWindows } from './tab-windows'
import { errorText } from './text'
import { closeByPerson } from './undelivered-closes'
import { isTabWindow, windowLabel } from './window-kind'
import { activate, focusActiveTerminal, isDesktop, nameOf, noteTaken, openDesktopTab, openPersonView, openRunningAgentTab, openSessionTab, openTabOn, releaseTab, stripTabs, tabCore, tabPlaced, terminalKind, workspace, type AnyTab } from './workspace'

const ASK_EVENT = 'tab-ask'
const MAIN_EVENT = 'main-ask'

interface TabAsk {
  /** The tabs' names in the window process; the window that has one does what is asked. */
  ids: string[]
  act: 'show' | 'return'
  /** Of a remote desktop: its PowerShell, and whether to ask to start it. */
  powershell?: 'show' | 'start'
}
export type MainAsk = { side: Side } | { view: View; filter?: AuditPreset } | { open: 'terminal' | 'agent' | 'connect' }

let t: ComposerTranslation
let te: (key: string) => boolean
/** The page's texts, before anything here is drawn: the tabs of other windows are listed before `initTabWindows`. */
export function useTabWords(words: ComposerTranslation, has: (key: string) => boolean): void {
  t = words
  te = has
}

/** The tabs that are on their way: offered to a window that has not taken them yet, by the tab's key. */
export const moving = reactive(new Set<number>())

/** Why the tab cannot go to another window now (`display`: it has a window of its own kind); null when it can. */
export function whyStuck(tab: AnyTab): 'starting' | 'ended' | 'display' | null {
  if (isDesktop(tab)) return tab.kind === 'display' ? 'display' : stuck(tab.desktop.state.status)
  const attempt = tab.person?.attempt
  return stuck(tab.session.state.status, Boolean(tab.person && (!tab.person.name || (attempt && isRunning(attempt)))))
}

/** What another window needs to build the tab. */
function dataOf(tab: AnyTab): TabData | null {
  const core = tabCore(tab)
  if (!core) return null
  const name = nameOf(tab)
  if (isDesktop(tab)) return tab.kind === 'display' ? null : { kind: tab.kind, core, session: tab.name, name }
  const at = { core, terminal: tab.session.id, name }
  if (tab.agent) return { kind: 'agent', agent: tab.agent, ...at }
  if (tab.view) return { kind: 'session_view', session: tab.view, of: terminalKind(tab), ...at }
  if (tab.person) return { kind: 'person', session: tab.person.name, of: terminalKind(tab), host: tab.person.host, ...at }
  return { kind: 'terminal', ...at }
}

export interface MoveTo {
  /** Where in the strip of an open window. */
  index?: number | null
  /** A new window: under the pointer, or beside this one. */
  at?: 'pointer' | 'beside'
}

/** Offers the tab to a window (`new`, `main` or a window of tabs). It stays here, and works, until that window has it. */
export async function moveTab(key: number, to: string, where: MoveTo = {}): Promise<void> {
  const tab = stripTabs().find((x) => x.key === key)
  const data = tab && dataOf(tab)
  if (!tab || !data || moving.has(key)) return
  moving.add(key)
  const name = tabTitle(t, tab)
  // The new window has room for the tab as it is now, so a terminal keeps its lines.
  const panel = document.getElementById(`panel-${key}`)?.getBoundingClientRect()
  const size = to === 'new' && panel?.width ? { width: Math.round(Math.max(640, panel.width)), height: Math.round(Math.max(400, panel.height + 48)) } : {}
  try {
    if (isDesktop(tab)) tab.desktop.releaseAll()
    else await tab.session.sent()
    await tabWindowsApi.move(data, to, { title: name, index: where.index ?? null, ...(to === 'new' ? { at: where.at ?? 'beside' } : {}), ...size })
    // The keyboard goes where the tab goes; a new window has it by itself.
    if (to !== 'new') await tabWindowsApi.focus(to).catch(() => {})
  } catch (e) {
    moving.delete(key)
    notMoved(name, errorText(t, te, asApiError(e)))
  }
}
const notMoved = (name: string, text: string) =>
  notify({ key: 'tab-stays', tone: 'warning', icon: 'appWindow', title: t('tabWindow.stays', { name }), text, timeout: 12000, testid: 'toast-tab-stays' })

/** The open windows of tabs other than this one, each with a tab to be known by. */
export function otherWindows(): { window: string; tabs: PlacedTab[] }[] {
  const by = new Map<string, PlacedTab[]>()
  for (const p of tabWindows.tabs) if (p.window !== windowLabel() && p.window !== 'main') by.set(p.window, [...(by.get(p.window) ?? []), p])
  return [...by].map(([window, tabs]) => ({ window, tabs }))
}
/** The tabs that are in other windows than the main one. */
export const tabsElsewhere = (): PlacedTab[] => tabWindows.tabs.filter((p) => p.window !== 'main')

/** What a tab in another window is called here: the person's name for it, else what this window knows of its session or agent
 *  (a title its program gave it is known to its own window only). */
export function placedTitle(p: PlacedTab): string {
  const { tab } = p
  if (tab.name) return tab.name
  if (tab.kind === 'agent') return agentTitle(t, tab.agent ?? '', agentsFor(tab.core).find((a) => a.terminal === tab.terminal)?.directory)
  if (!tab.session) return t('terminal.tabTitle')
  if (tab.kind === 'web') return t('web.view.title', { name: tab.session })
  const kind = tab.kind === 'rdp' || tab.kind === 'vnc' ? tab.kind : (tab.of ?? 'ssh')
  const name = namedWithAddress(tab.session, sessionOf(tab.session, kind, tab.core), services.sessions)
  return tab.kind === 'person' ? name : t(tab.kind === 'session_view' ? 'sessions.view.title' : 'rdp.view.title', { name })
}

/** The tab of an agent or a session when it is in another window than this one. */
export function elsewhereTab(core: string | null | undefined, what: { terminal: string } | { kind: 'ssh' | 'console' | 'rdp' | 'vnc' | 'web'; session: string }): PlacedTab | undefined {
  const p = 'terminal' in what ? tabWindows.tabs.find((x) => x.tab.core === (core ?? null) && x.tab.terminal === what.terminal) : tabAbout(tabWindows.tabs, { core: core ?? null, ...what })
  return p && p.window !== windowLabel() ? p : undefined
}

/** Brings forward the window that has the tab, and the tab in it. */
export async function goTo(p: PlacedTab, powershell?: TabAsk['powershell']): Promise<void> {
  await emit(ASK_EVENT, { ids: [p.id], act: 'show', powershell } satisfies TabAsk).catch(() => {})
  await tabWindowsApi.focus(p.window).catch((e) => notify({ key: 'tab-window', tone: 'warning', icon: 'appWindow', title: errorText(t, te, asApiError(e)), timeout: 8000 }))
}

/** The tabs asked back together: what the person looks at in this window stays in view. */
const recalled = new Set<string>()
/** Brings every tab of the other windows back to the main one. */
export async function bringAllBack(): Promise<void> {
  const ids = tabsElsewhere().map((p) => p.id)
  for (const id of ids) recalled.add(id)
  await emit(ASK_EVENT, { ids, act: 'return' } satisfies TabAsk).catch(() => {})
}

/** Opens something of the workspace in the main window and brings it forward (from a window of tabs). */
export function inMain(ask: MainAsk): void {
  void emit(MAIN_EVENT, ask).catch(() => {})
  void tabWindowsApi.focus('main').catch(() => {})
}

/** The tab a window gets, built as it was: the same terminal or session, opened again from what the core has. */
function build(p: PlacedTab): AnyTab | null {
  const { tab, tab: { core, terminal, session } } = p
  const attach = terminal ? reopenOpener((id, cols, rows, c) => api.resize(id, cols, rows, c), terminal, core) : null
  if (tab.kind === 'rdp' || tab.kind === 'vnc' || tab.kind === 'web') return session ? openDesktopTab(session, tab.kind, core) : null
  if (tab.kind === 'session_view') return session ? openSessionTab(session, tab.of ?? 'ssh', core) : null
  if (tab.kind === 'person' && session) return openPersonView(session, tab.host ?? '', core, tab.of ?? 'ssh')
  if (!attach || !terminal) return null
  return tab.kind === 'agent' && tab.agent ? openRunningAgentTab(tab.agent, terminal, core, attach) : openTabOn(core, attach)
}

/** The tab of this window that shows what `p` names, whether it came from another window or never left. */
const localOf = (p: PlacedTab): AnyTab | undefined => tabPlaced(p.id)

function take(p: PlacedTab, index: number | null, returned = false): void {
  if (localOf(p)) return
  const shown = workspace.activeKey
  const tab = build(p)
  if (!tab) return
  noteTaken(tab, p, index)
  const quiet = returned || recalled.delete(p.id)
  // Nobody asked for this tab to be shown: what the person looks at stays.
  if (quiet && shown !== null) activate(shown)
  else if (isDesktop(tab)) requestAnimationFrame(() => tab.desktop.focus())
  if (returned) {
    const name = tabTitle(t, tab)
    notify({ key: `tab-back-${p.id}`, tone: 'info', icon: 'inTab', title: t('tabWindow.back', { name }), timeout: 8000, testid: 'toast-tab-back', ...(shown !== null ? { action: { label: t('tabWindow.show'), run: () => show(tab), testid: 'toast-tab-back-show' } } : {}) })
  } else announce(t(isTabWindow() ? 'tabWindow.said.here' : 'tabWindow.said.docked', { name: tabTitle(t, tab) }))
}

function show(tab: AnyTab, powershell?: TabAsk['powershell']): void {
  if (powershell && isDesktop(tab) && tab.powershell) {
    tab.powershell.state.shown = true
    if (powershell === 'start') tab.powershell.state.asking = true
  }
  activate(tab.key)
  requestAnimationFrame(() => focusActiveTerminal())
}

/** Starts following the tabs that come and go; last of the window's start, so that a tab is taken only by a window that works.
 *  `open` shows a panel or a view (panels.ts), in the main window. */
export async function initTabWindows(open: (ask: MainAsk) => void): Promise<UnlistenFn> {
  const offs = [
    await listen<TabAsk>(ASK_EVENT, ({ payload }) => {
      for (const id of payload.ids) {
        const tab = tabPlaced(id)
        if (!tab) continue
        if (payload.act === 'show') show(tab, payload.powershell)
        else if (isTabWindow()) void moveTab(tab.key, 'main')
      }
    }),
  ]
  if (!isTabWindow()) {
    offs.push(
      await listen<MainAsk>(MAIN_EVENT, ({ payload }) => open(payload)),
      // A window of tabs closed a terminal while its core was not linked: this window sends the close, now or once it is.
      await listen<{ core: string; terminal: string }>(TAB_CLOSE_EVENT, ({ payload }) => void closeByPerson((id, core) => api.close(id, core), payload.terminal, payload.core)),
    )
  }
  offs.push(
    await followTabs({
      take,
      leave: (p) => {
        const tab = localOf(p)
        if (!tab) return
        moving.delete(tab.key)
        const name = tabTitle(t, tab)
        void releaseTab(tab)
        // The keyboard was in the tab, or on its button: it goes to the tab shown next.
        requestAnimationFrame(() => {
          if (!document.activeElement || document.activeElement === document.body) focusActiveTerminal()
        })
        if (p.window !== 'main') announce(t('tabWindow.said.moved', { name }))
      },
      stays: (ended) => {
        const tab = tabPlaced(ended.id) ?? stripTabs().find((x) => moving.has(x.key))
        if (!tab) return
        moving.delete(tab.key)
        if (ended.why === 'tab_closed') return
        notMoved(tabTitle(t, tab), ended.why === 'refused' && ended.code ? errorText(t, te, { code: ended.code } as never) : t('tabWindow.staysText'))
      },
    }),
  )
  return () => offs.forEach((off) => off())
}

