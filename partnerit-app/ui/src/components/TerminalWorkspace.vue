<script setup lang="ts">
// The workspace: one thin top bar, the work area and a status bar.
//   Top bar, in two parts (job-ybud): the button for two tabs together, then the tabs of terminals, desktops and views (a tablist) in a recessed strip, with the list of all tabs when
//   they do not all fit; and a tray of tools at the window's end. The tray has one menu with everything that opens a
//   panel or a view, each with its shortcut and count, then the settings and, under who is signed in, "Log out"
//   (job-9etl). Beside the menu stands what must be seen without opening it: held commands, sessions that wait for the
//   person and open incidents; and the "+" that opens a new tab (a terminal, an agent, a connection). The workspace
//   filters are in the views they narrow, not here (job-lmk7). The tray stays at the end when tabs open or close: the tab strip gives way, not the
//   tools. Only when the strip is down to its floor (the selected tab, readable) does the bar take two rows: the strip
//   across the whole window, the tools under it (views.css); no tool is cut.
//   Work area: the start screen while no terminal or desktop tab is open (StartScreen.vue); the terminals, or the view
//   (audit, incidents, issues, systems) whose tab is selected (job-x3ac), with one side panel at its end.
//   Two terminals or sessions can be shown together, side by side or one above the other (split.ts has the rules).
//   Under the top bar, only when the application's tools did not start: what does not work, why, and Try again.
//   Status bar: a failed login renewal, the core in use, the synchronisation indicator, the work mode, the shortcut list.
//   A window of tabs (window-kind.ts) has the strip with its button and the work area of its own tabs; the rest is the main
//   window's. While the main window's tabs are in other windows, a button in its tray lists them.
// In the standalone work mode nothing of the synchronisation exists: no indicator, no panel, no notification.
// The keyboard model is in keyboard.ts.
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { vMore } from '../scroll-ends'
import { activate, agentTabFor, allTabs, closeTab, isDesktop, isViewTab, stripTabs, tabCore, tabOfTerminal, terminalKind, workspace, isShown, nameOf, naming, paneKeyOf, paneTabs, partnerOf, shownKeys, split, splitLayout, twoShown, viewTabOf, widthsOf, type AnyTab, type StripTab, type Tab, type ViewName, type ViewTab } from '../workspace'
import { clampShare, inPair } from '../split'
import { automaticTitle, shellTitle, tabCli, tabDetail, tabIcon, tabTitle, VIEW_ENTRY, viewControlled } from '../tab-name'
import { coreLinkDown, coreTag, itemKey } from '../cores'
import { app, isStandalone } from '../state'
import { api, tabWindowsApi } from '../api'
import { audit } from '../audit'
import { agentOf, displaySeen, endedCleanly, endedOf, forgetEnded, remoteSessions, services, sessionOf, syncShown, userHasControl } from '../services'
import { inbox } from '../inbox'
import { agentEndText } from '../text'
import { holdFrom, shortCommand, watchHoldEnds } from '../held-ends'
import { menuLine } from '../held-menu'
import { watchMessages } from '../held-messages'
import { notify, announce, toasts, withdraw } from '../notify'
import { closeAgentStart, openSide, showView, side, toggleSide, ui } from '../panels'
import { installShortcuts, keysOf, withKeys } from '../keyboard'
import { useRoving } from '../roving'
import AccountHead from './AccountHead.vue'
import NewTabMenu from './NewTabMenu.vue'
import PaneHead from './PaneHead.vue'
import SplitDivider from './SplitDivider.vue'
import SplitMenu from './SplitMenu.vue'
import TabMenu from './TabMenu.vue'
import TabNameField from './TabNameField.vue'
import AgentStart from './AgentStart.vue'
import ApprovalPanel from './ApprovalPanel.vue'
import DesktopPanel from './DesktopPanel.vue'
import DisplayPanel from './DisplayPanel.vue'
import WebPanel from './WebPanel.vue'
import AuditView from './AuditView.vue'
import IncidentsView from './IncidentsView.vue'
import SessionsPanel from './SessionsPanel.vue'
import ShortcutsDialog from './ShortcutsDialog.vue'
import StatusBar from './StatusBar.vue'
import SyncPanel from './SyncPanel.vue'
import TerminalPanel from './TerminalPanel.vue'
import ViewPane from './ViewPane.vue'
import ToolsFailed from './ToolsFailed.vue'
import CoreLinkBand from './CoreLinkBand.vue'
import { linkDown } from '../link'
import StartScreen from './StartScreen.vue'
import LoadingState from './ui/LoadingState.vue'
import MenuButton from './ui/MenuButton.vue'
import CliMark from './ui/CliMark.vue'
import StateIcon from './ui/StateIcon.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import ToastRegion from './ui/ToastRegion.vue'
// The systems and the knowledge base (a separate block, so the imports above stay as they were).
import { kb } from '../kb'
import { view } from '../panels'
import { systemsCount } from '../registry'
import KbView from './KbView.vue'
import { issues } from '../issues'
import IssueDialogs from './IssueDialogs.vue'
import IssuesView from './IssuesView.vue'
import WorkspacesDialog from './WorkspacesDialog.vue'
import { chosen as workspaceChosen, pathText, scope } from '../workspace-scope'
import { connectAskOf } from '../workspace-questions'
import { workspaceOf } from '../workspace-text'
import { askingOf, lookedAt } from '../ssh-questions'
import { connectUi } from '../access'
import { waitingKeys } from '../session-wait'
import { agentTitleOf } from '../agent-name'
import { delegated, heldByPerson, personRow, questionFor, type HandoverQuestion } from '../person-sessions'
import { MENU_ID } from '../focus-return'
import { activityOf, followTabs, newsOf } from '../tab-news'
import { minutesSince } from '../tab-news-rules'
import { tabsElsewhere } from '../tab-moves'
import { askingElsewhere } from '../question-owner'
import { tabDrag, useTabDrag } from '../tab-drag'
import { isTabWindow } from '../window-kind'
import TabDragMarks from './TabDragMarks.vue'
import TabsElsewhere from './TabsElsewhere.vue'
import { closeTabByPerson, closing } from '../agent-programs'
import AgentProgramsDialog from './AgentProgramsDialog.vue'
import AccessEntryDialog from './AccessEntryDialog.vue'
import AskAgentDialog from './AskAgentDialog.vue'
import ConnectAddressDialog from './ConnectAddressDialog.vue'
import ConnectDialog from './ConnectDialog.vue'
import HostPicker from './HostPicker.vue'

const { t, te } = useI18n()
const tablist = ref<HTMLElement | null>(null)
const toolbar = ref<HTMLElement | null>(null)
let uninstall: (() => void) | null = null
/** This is the main window, with the whole workspace. */
const main = !isTabWindow()

onMounted(() => {
  uninstall = installShortcuts()
})
onBeforeUnmount(() => uninstall?.())

// The terminal tabs, the desktop tabs and the tabs of the views, in the order they were opened.
const strip = computed(() => allTabs())
const plainStrip = computed(() => stripTabs())
/** The tab of a view: its name, with the workspace its filter stands at. */
const viewTitle = (tab: ViewTab) => t(VIEW_ENTRY[tab.page].label)
const viewScope = (tab: ViewTab) => {
  const w = workspaceChosen[tab.page].value
  return w ? pathText(w) : ''
}
const viewTip = (tab: ViewTab) => (viewScope(tab) ? `${viewTitle(tab)} · ${viewScope(tab)}` : viewTitle(tab))
/** The name of any tab of the strip, for the watchers that settle its layout. */
const stripTitle = (tab: StripTab) => (isViewTab(tab) ? `${viewTitle(tab)} ${viewScope(tab)}` : title(tab))
/** The agent's CLI by its name; for the sentences about the agent itself. */
const cliName = (tab: AnyTab) => (isDesktop(tab) || !tab.agent ? '' : t(`agent.cli.${tab.agent}`))
/** What the tab is called, and its automatic name, which has the real host or folder (tab-name.ts). */
const title = (tab: AnyTab): string => tabTitle(t, tab)
const real = (tab: AnyTab): string => automaticTitle(t, tab)
/** A long title in two parts: the end is the last eight characters of the name with what the title adds in brackets. */
function longTitle(tab: AnyTab): { start: string; end: string } | null {
  const whole = title(tab)
  if (whole.length <= 24) return null
  const m = /^(.+?)(.{8}(?: \([^()]{1,16}\))?)$/u.exec(whole)
  return m ? { start: m[1], end: m[2] } : null
}
/** A name as short as "Terminal", which every new terminal has: it is never cut (components.css), since it would save a few pixels. */
const shortTitle = (tab: AnyTab) => [...title(tab)].length <= 8 && !tagOf(tab)
// The launch and the end of an agent's tab. The terminal's id is not reactive: it is set while the tab starts, so
// both are asked only once the tab's state (which is reactive) says it has started.
const started = (tab: AnyTab): tab is Tab => !isDesktop(tab) && Boolean(tab.agent) && tab.session.state.status !== 'starting'
const guardOf = (tab: AnyTab) => (started(tab) ? agentOf(tab.session.id, tab.session.core)?.guard : undefined)
const endOf = (tab: AnyTab) => (started(tab) ? endedOf(tab.session.id, tab.session.core) : undefined)
/** An interactive Copilot CLI launch before the user's first prompt (job-ir5): its guard is not known yet. */
const waitingOf = (tab: AnyTab) => {
  const a = started(tab) ? agentOf(tab.session.id, tab.session.core) : undefined
  return Boolean(a && a.guard === 'checking' && a.waiting_for_prompt)
}
/** How many warnings the launch's preparation reported (job-3o6); the bar above the terminal lists them. */
/** What the tab's agent does now (tab-news.ts). */
const activity = (tab: AnyTab) => (isDesktop(tab) ? 'none' : activityOf(tab).state)
/** A command of the tab's agent is held: the approval panel has the question. */
const heldOf = (tab: AnyTab) => {
  const a = started(tab) ? agentOf(tab.session.id, tab.session.core) : undefined
  return Boolean(a && services.holds.some((h) => h.view.conversation === a.conversation && (h.view.core ?? null) === (a.core ?? null)))
}
/** How long the agent has been working: "12 min"; null in its first minute. */
const minute = ref(Date.now())
const minutes = window.setInterval(() => (minute.value = Date.now()), 30_000)
onBeforeUnmount(() => window.clearInterval(minutes))
watch(() => workspace.tabs.map((tab) => activity(tab)).join(), () => (minute.value = Date.now()), { flush: 'sync' })
function workingFor(tab: AnyTab): string | null {
  if (isDesktop(tab) || activity(tab) !== 'working') return null
  const n = minutesSince(activityOf(tab).since, minute.value)
  return n ? t(n < 60 ? 'tabNews.minutes' : 'tabNews.hours', { h: Math.floor(n / 60), m: n % 60 }) : null
}
const warningsOf = (tab: AnyTab) => (started(tab) ? (agentOf(tab.session.id, tab.session.core)?.launch_warnings.length ?? 0) : 0)
const endedTab = (tab: AnyTab) => (isDesktop(tab) ? tab.desktop.state.status === 'ended' : tab.session.state.status === 'ended')
/** A desktop, or the view of an agent's session, that the user controls: the agents are paused there, which the strip keeps in sight. */
// A person's own desktop is under the person's control from the start: nothing for the strip to keep in sight there.
const controlled = (tab: AnyTab) => {
  if (!isDesktop(tab)) return tab.session.state.status === 'running' && viewControlled(tab)
  if (tab.desktop.state.status !== 'running') return false
  const row = sessionOf(tab.name, tab.kind, tab.desktop.core)
  return userHasControl(row) && !heldByPerson(row)
}
/** The person's own session shown in the tab (design direct-connect.md 6.4), once the core has named it. */
const personOf = (tab: AnyTab) => {
  if (isDesktop(tab)) return tab.kind === 'display' ? undefined : personRow(tab.kind, tab.name, tab.desktop.core)
  return tab.person?.name ? personRow(terminalKind(tab), tab.person.name, tab.session.core) : undefined
}
/** An agent asks for the tab's session: the strip marks the tab, like an ssh question, since the answer is there. */
const personAsks = (tab: AnyTab): HandoverQuestion | undefined => {
  const row = personOf(tab)
  return row ? questionFor(row.kind, row.name, row.core) : undefined
}
/** The tab's agent waits for an answer: it wants to connect outside its workspace. */
const connectAsks = (tab: AnyTab) => (isDesktop(tab) || !tab.agent || tab.session.state.status === 'starting' ? undefined : connectAskOf(tab.session.id, tab.session.core))
/** The tab's session is the person's, handed to an agent: "With agent" stays in sight until it comes back. */
const personWith = (tab: AnyTab) => delegated(personOf(tab))
/** The link to the tab's own core is down and being linked again: the tab shows its last picture. */
const tabLinkDown = (tab: AnyTab) => {
  const core = tabCore(tab)
  return core === (app.state?.active_core ?? null) ? linkDown() : coreLinkDown(core)
}
/** A web tab whose browser runs on this computer (the opt-in local-browser mode): the tab says so in a word. */
const localBrowser = (tab: AnyTab) => isDesktop(tab) && tab.kind === 'web' && sessionOf(tab.name, 'web', tab.desktop.core)?.web?.placement === 'local'
/** The tab has the place of a mark that comes and goes: an agent's always, another terminal's while it is not the selected one. */
const hasSlot = (tab: AnyTab) => !isDesktop(tab) && (Boolean(tab.agent) || tab.key !== workspace.activeKey)
/** Something of its agent waits for the person: a held command, or the agent's own question in its terminal. */
const wants = (tab: AnyTab) => heldOf(tab) || activity(tab) === 'needs_person'
/** The one mark a tab shows, the first that applies: what waits for the person there (its ssh asks a question, an agent
 *  asks for the session, a command waits for approval, the agent asks in its terminal), then what is wrong or different about it,
 *  then what its agent does. The tooltip says all of them. `slot`: it comes and goes while the tab is worked in, so it is the
 *  icon alone, in the selected tab too, in a place that is there without a mark as well: the tab's width never changes with it.
 *  Its words are in the tooltip, the accessible name and the list of all tabs (the owner's decision, 2026-12-28). */
function markOf(tab: AnyTab): { id: string; icon: IconName | 'working'; tone: string; label: string; asking?: string; slot?: boolean } | null {
  const asking = askingOf(tab)
  if (asking) return { id: 'asking', icon: asking === 'question' ? 'lock' : 'key', tone: 'info', label: t(asking === 'question' ? 'prompt.tab.short' : 'prompt.tab.noticeShort'), asking }
  if (personAsks(tab)) return { id: 'person-asks', icon: 'agent', tone: 'info', label: t('person.tab.asks') }
  if (connectAsks(tab)) return { id: 'connect-asks', icon: 'workspace', tone: 'info', label: t('person.tab.asks') }
  if (heldOf(tab)) return { id: 'held', icon: 'shield', tone: 'info', label: t('tabNews.held'), slot: true }
  if (activity(tab) === 'needs_person') return { id: 'needs', icon: 'message', tone: 'info', label: t('tabNews.needs'), slot: true }
  if (guardOf(tab) === 'not_guarded') return { id: 'unguarded', icon: 'shieldOff', tone: 'danger', label: t('agent.guard.notGuardedShort') }
  // What the tab shows is the last picture (CoreLinkBand.vue says more).
  if (tabLinkDown(tab) && !endedTab(tab)) return { id: 'link-down', icon: 'refresh', tone: 'warning', label: t('coreLink.tab') }
  if (endOf(tab)) return { id: 'ended', icon: 'alert', tone: 'warning', label: t('agent.ended.short') }
  if (personWith(tab)) return { id: 'person-with', icon: 'agent', tone: 'warning', label: t('person.tab.with') }
  if (controlled(tab)) return { id: 'control', icon: 'keyboard', tone: 'warning', label: t('rdp.view.userShort') }
  if (newsOf(tab.key) === 'finished') return { id: 'finished', icon: 'check', tone: 'success', label: t('tabNews.finished'), slot: true }
  if (activity(tab) === 'working') return { id: 'working', icon: 'working', tone: 'neutral', label: t('tabNews.working'), slot: true }
  if (warningsOf(tab)) return { id: 'warnings', icon: 'alert', tone: 'warning', label: t('agent.warnings.short'), slot: true }
  if (waitingOf(tab)) return { id: 'waiting', icon: 'message', tone: 'neutral', label: t('agent.guard.waitingShort'), slot: true }
  if (newsOf(tab.key) === 'output') return { id: 'output', icon: 'news', tone: 'neutral', label: t('tabNews.output'), slot: true }
  return null
}
/** The tab's core by its short name, when tabs name their core (cores.ts `coreTag`). */
const tagOf = (tab: AnyTab) => coreTag(t, tabCore(tab))
/** The tab's tooltip: an agent's tab also says where the agent works now, or how it ended. An inactive tab shows its
 *  mark as an icon alone, so the tooltip also carries the mark's words, each state on a line of its own: not guarded,
 *  waiting for the first message, the number of launch warnings (a tab shows one mark, the tooltip all of them). A name
 *  the person gave stands on a line above the automatic one, so the real host or folder is always there. */
const tip = (tab: AnyTab): string => (nameOf(tab) ? `${nameOf(tab)}\n${realTip(tab)}` : realTip(tab))
function realTip(tab: AnyTab): string {
  const n = warningsOf(tab)
  const asking = askingOf(tab)
  const marks =
    (asking ? `\n${t(asking === 'question' ? 'prompt.tab.tip' : 'prompt.tab.noticeTip')}` : '') +
    (personAsks(tab) ? `\n${t('person.tab.asksTip')}` : '') +
    (connectAsks(tab) ? `\n${t('workspaces.ask.tabTip')}` : '') +
    (heldOf(tab) ? `\n${t('tabNews.heldTip')}` : '') +
    (activity(tab) === 'needs_person' ? `\n${t('tabNews.needsTip')}` : '') +
    (personWith(tab) ? `\n${t('person.tab.withTip')}` : '') +
    (guardOf(tab) === 'not_guarded' ? `\n${t('agent.guard.notGuarded')}` : '') +
    (tabLinkDown(tab) && !endedTab(tab) ? `\n${t('coreLink.tabTip')}` : '') +
    (activity(tab) === 'working' ? `\n${workingFor(tab) ? t('tabNews.workingFor', { time: workingFor(tab) }) : t('tabNews.workingTip')}` : '') +
    (newsOf(tab.key) ? `\n${t(`tabNews.${newsOf(tab.key)}Tip`)}` : '') +
    (waitingOf(tab) ? `\n${t('agent.guard.waitingBadge')}` : '') +
    (n ? `\n${t('agent.warnings.show', { n })}` : '')
  const local = localBrowser(tab) ? `\n${t('web.local.tip')}` : ''
  const tag = tagOf(tab)
  const core = tag ? `\n${t('cores.tag.line', { core: tag })}` : ''
  const end = endOf(tab)
  if (end) return agentEndText(t, cliName(tab), end) + core + marks
  if (controlled(tab)) return `${real(tab)}: ${t('rdp.view.userTitle')}${core}${local}`
  const a = started(tab) ? agentOf(tab.session.id, tab.session.core) : undefined
  // The agent's own title may be cut in the strip: the tooltip has it whole, above where the agent works.
  const own = !isDesktop(tab) ? agentTitleOf(t, tab) : null
  return (a ? (own ? `${own}\n` : '') + t('agent.tabTip', { cli: cliName(tab), directory: a.current_directory }) : real(tab) + (shellTitle(tab) ? `\n${t('terminal.programTitle', { title: shellTitle(tab) })}` : '')) + (a?.workspace ? `\n${t('workspaces.inline', { names: workspaceOf(t, a.workspace) })}` : '') + core + local + marks
}
const tabOf = (el: HTMLElement) => allTabs().find((x) => String(x.key) === el.dataset.key)

// ---- tabs: arrows select (selection follows focus) and keep the keyboard in the strip; a click or Enter gives the
// keyboard to the terminal; Delete closes the focused tab.
useRoving(tablist, {
  items: '[role=tab]',
  focusgroup: 'tablist',
  current: () => tablist.value?.querySelector<HTMLElement>('[aria-selected=true]') ?? null,
  onMove: (el) => {
    const tab = tabOf(el)
    if (tab) activate(tab.key)
  },
})
// Not the items of the menus of the bar: they have arrow keys of their own.
// Tab comes to the menu first: the buttons beside it come and go.
useRoving(toolbar, { items: 'button:not([data-menu-item])', focusgroup: 'toolbar wrap', current: () => document.getElementById(MENU_ID) })

function select(tab: StripTab): void {
  activate(tab.key)
  // A view's tab gives the keyboard to the view's heading, where its own keyboard starts.
  requestAnimationFrame(() => (isViewTab(tab) ? document.getElementById(`${tab.page}-title`)?.focus() : isDesktop(tab) ? tab.desktop.focus() : tab.session.focus()))
}

// ---- tabs in windows of their own (tab-moves.ts)
/** The tabs of the other windows, and whether a question waits in one of them. */
const away = computed(() => (main ? tabsElsewhere().length : 0))
const awayAsks = computed(() => (main ? askingElsewhere().size : 0))
const awayTip = computed(() => t(awayAsks.value ? 'tabWindow.elsewhereAsks' : 'tabWindow.elsewhere', { n: away.value, asks: awayAsks.value }))
const awayMenu = ref<InstanceType<typeof MenuButton> | null>(null)
// The window of tabs is called after the tab it shows.
const windowTitle = computed(() => {
  const tab = plainStrip.value.find((x) => x.key === workspace.activeKey)
  return tab && !main ? title(tab) : null
})
watch(windowTitle, (name) => name && void tabWindowsApi.setTitle(name).catch(() => {}), { immediate: true })

/** From the list of tabs: the tab is shown, scrolled into the strip's view, and has the keyboard. */
const tabMenu = ref<InstanceType<typeof MenuButton> | null>(null)
function chooseTab(tab: StripTab): void {
  tabMenu.value?.close()
  select(tab)
}

// The menu of a tab (TabMenu.vue) and its name (TabNameField.vue): the right button, the Menu key or Shift+F10; F2 or a
// double click.
const tabActions = ref<InstanceType<typeof TabMenu> | null>(null)
const named = computed(() => plainStrip.value.find((tab) => tab.key === naming.key))
function onTabContext(e: MouseEvent, tab: StripTab): void {
  e.preventDefault()
  // The keyboard opened it already (some systems send this event after the key as well).
  if (!tabActions.value?.isOpen()) void tabActions.value?.show(tab, e.clientX, e.clientY)
}
// The first click of the two may have moved the strip: only two clicks on one tab name it.
let clicked: number[] = []
function onTabClick(tab: StripTab): void {
  clicked = [...clicked.slice(-1), tab.key]
  select(tab)
}
function onTabDouble(tab: StripTab): void {
  // After the click has given the keyboard to the terminal, so that it goes back there.
  if (clicked.every((key) => key === tab.key)) requestAnimationFrame(() => (naming.key = tab.key))
}

function onTabKey(e: KeyboardEvent): void {
  if (e.ctrlKey || e.altKey || e.metaKey) return
  const el = (e.target as HTMLElement).closest<HTMLElement>('[role=tab]')
  const tab = el && tabOf(el)
  if (!tab) return
  if (e.key === 'ContextMenu' || (e.key === 'F10' && e.shiftKey)) {
    e.preventDefault()
    const box = el.getBoundingClientRect()
    return void tabActions.value?.show(tab, box.left, box.bottom)
  }
  if (e.shiftKey) return
  if (e.key === 'F2' && !isViewTab(tab)) {
    e.preventDefault()
    naming.key = tab.key
  }
  if (e.key !== 'Delete') return
  e.preventDefault()
  void closeTabByPerson(tab.key).then(() => {
    // A question about its programs has the keyboard now.
    if (!closing.ask) tablist.value?.querySelector<HTMLElement>('[aria-selected=true]')?.focus()
  })
}

/** The wheel moves the strip sideways (its scrollbar is not drawn); a sideways wheel or touchpad already does. */
function onTabWheel(e: WheelEvent): void {
  const strip = tablist.value
  if (!strip || e.deltaX !== 0 || e.deltaY === 0 || strip.scrollWidth <= strip.clientWidth) return
  e.preventDefault()
  strip.scrollLeft += e.deltaY
}

/** The middle button closes a tab, as in other tabbed tools. */
function onTabAux(e: MouseEvent, tab: StripTab): void {
  if (e.button !== 1) return
  e.preventDefault()
  void closeTabByPerson(tab.key)
}

// More tabs than fit: the strip is marked, so its end is drawn as an edge (components.css), and the selected tab is
// kept whole in view, with its close button. That is settled again whenever the strip's layout changes: another tab
// is selected, a tab opens or closes, the window or the text size changes.
// Each end with tabs past it fades out (components.css); the marks follow the strip as it scrolls.
const overflowing = ref(false)
const fadeStart = ref(false)
/** Tabs lie before the strip's start, and none is cut there: the start is an edge, as its end is. */
const edgeStart = ref(false)
const fadeEnd = ref(false)
// The fade is 2.5rem, narrower when the selected tab leaves less room beside it: a fade never covers the selected tab.
const FADE_REM = 2.5
const fade = ref(0)
/** A tab that waits for the person lies outside the part of the strip in view: the list of tabs says so. */
const hiddenAsks = ref(false)
let stripObserver: ResizeObserver | null = null
/** The tab that the strip's start cuts. */
function cutAtStart(strip: HTMLElement): HTMLElement | undefined {
  const start = strip.getBoundingClientRect().left + strip.clientLeft
  return [...strip.querySelectorAll<HTMLElement>('.tab')].find((el) => {
    const b = el.getBoundingClientRect()
    return b.left < start - 1 && b.right > start + 1
  })
}
// A tab is read from its start: its icon, its name, then its mark. Cut there it was a mark without a name (job-ejmw). So
// wherever the strip comes to rest, it begins with the beginning of a tab. The widths that takes are set on single tabs
// and measured anew each time.
function fitTab(el: HTMLElement, width: number): void {
  el.style.setProperty('--tab-fit', `${width}px`)
  el.dataset.fit = 'true'
}
function releaseFits(): void {
  for (const el of tablist.value?.querySelectorAll<HTMLElement>('.tab[data-fit]') ?? []) {
    el.style.removeProperty('--tab-fit')
    delete el.dataset.fit
  }
}
function settleStart(strip: HTMLElement, selected: HTMLElement, margin: number, rem: number): void {
  const cut = cutAtStart(strip)
  if (!cut || cut === selected) return
  const start = strip.getBoundingClientRect().left + strip.clientLeft
  const end = start + strip.clientWidth
  const box = (el: HTMLElement) => el.getBoundingClientRect()
  // The whole tab, when the selected one stays in view and clear of the fade at the end.
  const hidden = start - box(cut).left
  const last = !selected.nextElementSibling
  if (box(selected).right + hidden + (last ? 0 : margin) <= end) {
    strip.scrollLeft -= hidden
    return
  }
  // The tab in the room it has, while that holds all of it but the end of its name: 3rem of a name can be told apart.
  const seen = box(cut).right - start
  const least = box(cut).width - Math.max(0, (cut.querySelector('.tab-title')?.getBoundingClientRect().width ?? 0) - 3 * rem)
  const narrow = (width: number) => {
    fitTab(cut, width)
    strip.scrollLeft -= start - box(cut).left
  }
  if (seen >= least) return narrow(seen)
  // The selected tab gives up what is missing when it would otherwise be the only one in view.
  const others = [...strip.querySelectorAll<HTMLElement>('.tab')].filter((el) => el !== cut && el !== selected && box(el).left >= start - 1 && box(el).left < end + seen - 2 * rem)
  const both = seen + box(selected).width
  const width = Math.min(least, both - 10 * rem)
  if (!others.length && width >= 5.5 * rem) {
    fitTab(selected, both - width)
    return narrow(width)
  }
  // Else it leaves the view: the strip moves on, and at its end the tabs in view take the room, first one whose name is cut.
  const over = seen - (strip.scrollWidth - strip.clientWidth - strip.scrollLeft)
  if (over > 0) {
    const missing = (el: HTMLElement) => {
      const name = el.querySelector<HTMLElement>('.tab-title')
      return name ? name.scrollWidth - name.clientWidth : 0
    }
    let left = over
    const short = others.find((el) => box(el).right <= end + 1 && missing(el) > 0)
    if (short) {
      const more = Math.min(left, missing(short) + 1)
      fitTab(short, box(short).width + more)
      left -= more
    }
    if (left > 0) fitTab(selected, box(selected).width + left)
  }
  strip.scrollLeft += seen
}
function markEdges(): void {
  const strip = tablist.value
  if (!strip) return
  // scrollLeft is negative in a right-to-left strip; its magnitude is the distance from the start either way.
  const from = Math.abs(strip.scrollLeft)
  const room = strip.scrollWidth - strip.clientWidth
  fadeEnd.value = overflowing.value && from < room - 1
  const box = strip.getBoundingClientRect()
  fadeStart.value = overflowing.value && from > 1 && Boolean(cutAtStart(strip))
  edgeStart.value = overflowing.value && from > 1 && !fadeStart.value
  hiddenAsks.value =
    overflowing.value &&
    [...strip.querySelectorAll<HTMLElement>('.tab[data-asking], .tab[data-person-asks=true], .tab[data-wants=true]')].some((el) => {
      const b = el.getBoundingClientRect()
      return b.right < box.left + 8 || b.left > box.right - 8
    })
}
function settleStrip(): void {
  const strip = tablist.value
  if (!strip) return
  // scrollWidth and clientWidth are whole pixels: a tab whose width has a fraction (the workspace in a view's tab) can
  // stand out of the strip by less than the one pixel allowed for rounding, so the edge of the last tab decides too.
  const last = strip.querySelector<HTMLElement>('.tab:last-of-type')
  const beyond = last ? last.getBoundingClientRect().right - strip.getBoundingClientRect().right > 0.5 : false
  overflowing.value = strip.scrollWidth > strip.clientWidth + 1 || beyond
  const selected = strip.querySelector<HTMLElement>('[data-selected=true]')
  if (selected && overflowing.value) {
    // By hand, not scrollIntoView: only the strip moves, never the page around it. The selected tab stops clear of
    // the fade at either end, unless it is the first or the last tab, where there is no fade.
    const rem = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16
    const margin = Math.floor(Math.min(FADE_REM * rem, Math.max(0, (strip.clientWidth - selected.offsetWidth) / 2)))
    fade.value = margin
    const at = selected.getBoundingClientRect().left - strip.getBoundingClientRect().left - strip.clientLeft + strip.scrollLeft
    const start = at - margin
    const end = at + selected.offsetWidth + margin
    if (start < strip.scrollLeft) strip.scrollLeft = start
    else if (end > strip.scrollLeft + strip.clientWidth) strip.scrollLeft = end - strip.clientWidth
    settleStart(strip, selected, margin, rem)
  }
  markEdges()
}
// The bar is cramped when the tools on one row and the strip's floor do not fit side by side: then the
// strip takes a row of its own and the tools wrap only if their row is still too short (views.css). Measured from the widths of the tools themselves, which do
// not change when they wrap, so the bar leaves the cramped state when one row fits again.
const topbar = ref<HTMLElement | null>(null)
const cramped = ref(false)
// The widest the strip can be beside the tools. The selected tab's cap (components.css) is a share of this and not of the
// strip itself: the strip is as wide as its tabs, so a percentage of it is no cap while that width is found and cuts the
// tab afterwards, which left an empty piece of strip after the last tab (job-ybud).
const stripRoom = ref(0)
/** The width of the list of tabs with its margins, when it was last shown. */
let listWidth = 0
/** The width of a flex container's items laid on one row, with its gaps and padding. */
function rowWidth(el: HTMLElement): number {
  const s = getComputedStyle(el)
  const items = [...el.children].filter((c): c is HTMLElement => c instanceof HTMLElement && c.offsetWidth > 0 && getComputedStyle(c).position !== 'absolute')
  const gap = parseFloat(s.columnGap) || 0
  const own = (parseFloat(s.paddingLeft) || 0) + (parseFloat(s.paddingRight) || 0) + (parseFloat(s.borderLeftWidth) || 0) + (parseFloat(s.borderRightWidth) || 0)
  return own + Math.max(0, items.length - 1) * gap + items.reduce((sum, c) => sum + c.offsetWidth, 0)
}
function settleBar(): void {
  const bar = topbar.value
  const strip = tablist.value
  const tools = toolbar.value
  if (!bar || !strip || !tools) return
  const s = getComputedStyle(bar)
  // The button before the first tab has its place in either layout.
  const lead = bar.querySelector<HTMLElement>('.split-menu')
  const l0 = lead && getComputedStyle(lead)
  const leadWidth = lead && l0 ? Math.ceil(lead.offsetWidth + (parseFloat(l0.marginLeft) || 0) + (parseFloat(l0.marginRight) || 0)) : 0
  const room = bar.clientWidth - (parseFloat(s.paddingLeft) || 0) - (parseFloat(s.paddingRight) || 0) - leadWidth
  const gap = parseFloat(s.columnGap) || 0
  const rem = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16
  // The selected tab at its narrowest and, beside it, another one that can be read and pressed.
  const floor = Math.min(16 * rem, room / 2, strip.scrollWidth)
  const others = tools.offsetWidth ? rowWidth(tools) + gap : 0
  // The list of tabs stands beside the strip as soon as the tabs do not all fit. A cramped bar has a whole row for them and
  // may not show the list, so there the question is whether they would fit on the single row: asked of the cramped row,
  // the answer would undo itself and the bar would change its rows for ever.
  const list = bar.querySelector<HTMLElement>('.tab-list')
  if (list?.offsetWidth) {
    const l = getComputedStyle(list)
    listWidth = Math.ceil(list.offsetWidth + (parseFloat(l.marginLeft) || 0) + (parseFloat(l.marginRight) || 0))
  }
  const tabs = [...strip.querySelectorAll<HTMLElement>('.tab')].map((el) => el.getBoundingClientRect())
  const tabsWidth = tabs.length ? Math.max(...tabs.map((b) => b.right)) - Math.min(...tabs.map((b) => b.left)) : 0
  const listed = overflowing.value || (cramped.value && others + tabsWidth > room)
  // The paddings of the two layouts differ by less than 1rem: a cramped bar becomes one row only with that much to spare.
  const spare = cramped.value ? rem : -0.5
  cramped.value = floor + (listed ? listWidth || 2.5 * rem : 0) + others > room - spare
  stripRoom.value = Math.max(0, Math.floor(room - (cramped.value ? 0 : others) - (overflowing.value ? listWidth : 0)))
}
const settleSoon = () =>
  requestAnimationFrame(() =>
    requestAnimationFrame(() => {
      releaseFits()
      settleBar()
      // The selected tab's cap follows the room measured there, so the strip is measured once it is on the page.
      void nextTick(settleStrip)
    }),
  )
onMounted(() => {
  settleSoon()
  if (typeof ResizeObserver !== 'function' || !tablist.value) return
  stripObserver = new ResizeObserver(settleSoon)
  stripObserver.observe(tablist.value)
  if (topbar.value) stripObserver.observe(topbar.value)
  // A count that appears on a tool widens the row the tools need.
  for (const el of topbar.value?.querySelectorAll<HTMLElement>('.toolbar button') ?? []) stripObserver.observe(el)
})
onBeforeUnmount(() => stripObserver?.disconnect())

// The bands under the top bar have a capped height (views.css); when their text does not fit they scroll, and only
// then is the row a named region with a tab stop, so a keyboard can scroll it (WebKitGTK does not focus scrollers).
const bands = ref<HTMLElement | null>(null)
const bandsScroll = ref(false)
let bandsObserver: ResizeObserver | null = null
let bandsChildren: MutationObserver | null = null
const measureBands = () => {
  const el = bands.value
  bandsScroll.value = Boolean(el && el.scrollHeight > el.clientHeight + 1)
}
onMounted(() => {
  if (!bands.value || typeof ResizeObserver === 'undefined') return
  bandsObserver = new ResizeObserver(measureBands)
  bandsObserver.observe(bands.value)
  for (const child of bands.value.children) bandsObserver.observe(child)
  bandsChildren = new MutationObserver(() => {
    for (const child of bands.value?.children ?? []) bandsObserver?.observe(child)
    measureBands()
  })
  bandsChildren.observe(bands.value, { childList: true })
})
onBeforeUnmount(() => {
  bandsObserver?.disconnect()
  bandsChildren?.disconnect()
})
// A mark that appears on a tab (its agent ended) widens it as well.
watch(() => [workspace.activeKey, workspace.tabs.length, workspace.desktops.length, workspace.views.length, services.ended.length, split.pair], settleSoon)
// So does the mark of a desktop the user takes control of.
watch(() => plainStrip.value.map((tab) => controlled(tab)).join(), settleSoon)
// An agent's tab gets its folder's name when the launch is known.
watch(() => strip.value.map(stripTitle).join('\n'), settleSoon)
// And the mark of a tab whose ssh asks a question.
watch(() => plainStrip.value.map((tab) => askingOf(tab)).join(), settleSoon)
watch(() => plainStrip.value.map((tab) => `${Boolean(personAsks(tab))}${Boolean(connectAsks(tab))}${personWith(tab)}`).join(), settleSoon)

watch(() => plainStrip.value.map((tab) => `${newsOf(tab.key)}${wants(tab)}`).join(), settleSoon)

// ---- two tabs together (split.ts): the work area is measured, since what fits is asked of its size; a pane becomes the
// one that is worked in when the keyboard or the pointer comes to it, and keeps the keyboard where it was put.
const deck = ref<HTMLElement | null>(null)
useTabDrag(tablist, deck)
let deckObserver: ResizeObserver | null = null
function measureDeck(): void {
  const el = deck.value
  if (el?.clientWidth) split.room = { width: el.clientWidth, height: el.clientHeight, rem: parseFloat(getComputedStyle(document.documentElement).fontSize) || 16 }
}
onMounted(() => {
  measureDeck()
  if (typeof ResizeObserver !== 'function' || !deck.value) return
  deckObserver = new ResizeObserver(measureDeck)
  deckObserver.observe(deck.value)
})
onBeforeUnmount(() => deckObserver?.disconnect())
function toPane(e: Event): void {
  if (!twoShown()) return
  const key = paneKeyOf(e.target as HTMLElement)
  if (key && key !== workspace.activeKey && isShown(key)) activate(key)
}
/** The panel of each kind of session that is a picture. */
const PANELS = { web: WebPanel, display: DisplayPanel, rdp: DesktopPanel, vnc: DesktopPanel }
const layout = computed(() => (twoShown() && splitLayout.value !== 'one' ? splitLayout.value : null))
/** The two tracks and the divider's; set by script, because the share is the person's. */
const tracks = computed(() => {
  if (!layout.value) return undefined
  const share = clampShare(split.share, layout.value, split.room, widthsOf(split.pair))
  const line = `minmax(0, ${share}fr) auto minmax(0, ${1 - share}fr)`
  return layout.value === 'columns' ? { gridTemplateColumns: line } : { gridTemplateRows: line }
})
/** What each panel is given: whether it is on screen, whether it is worked in, and its place of the two. */
const place = (tab: StripTab) => ({ 'data-pane': layout.value && isShown(tab.key) ? (split.pair?.first === tab.key ? 'first' : 'second') : undefined, 'data-active': layout.value && tab.key === workspace.activeKey ? 'true' : undefined })
const pane = <T extends AnyTab>(tab: T) => ({ id: `panel-${tab.key}`, tab, shown: isShown(tab.key), active: tab.key === workspace.activeKey, ...place(tab) })
/** The views, each in a pane of its own; without its tab a view has only its place. */
const VIEWS = { audit: AuditView, incidents: IncidentsView, issues: IssuesView, kb: KbView }
const viewPane = (page: ViewName) => {
  const tab = viewTabOf(page)
  return { page, shown: Boolean(tab && isShown(tab.key)), ...(tab ? { id: `panel-${tab.key}`, ...place(tab) } : {}) }
}
/** The tab of a view that has a pane beside another one. */
const paneOfView = (page: ViewName) => {
  const tab = viewTabOf(page)
  return layout.value && tab && isShown(tab.key) ? tab : undefined
}
/** The tab that this one is kept together with, for the strip. */
const withOther = (tab: StripTab) => {
  const other = partnerOf(tab.key)
  return other ? t('split.withOther', { name: tabTitle(t, other) }) : ''
}

const nameAt = (key: number | null) => {
  const tab = strip.value.find((x) => x.key === key)
  return tab ? tabTitle(t, tab) : ''
}
watch(
  () => split.pair,
  (pair, before) => {
    // Shown another way round: the person sees it, and the panes keep their names.
    if (pair && before && inPair(before, pair.first) && inPair(before, pair.second)) return
    if (pair && twoShown()) announce(t('split.said.on', { first: nameAt(pair.first), second: nameAt(pair.second), active: nameAt(workspace.activeKey) }))
    // Not after one of the two was closed: the other is simply the one shown.
    const other = before && !pair ? [before.first, before.second].find((key) => key !== workspace.activeKey) : undefined
    if (other !== undefined && nameAt(other) && nameAt(workspace.activeKey)) announce(t('split.said.off', { name: nameAt(workspace.activeKey), other: nameAt(other) }))
  },
)
watch(
  () => split.refused?.at,
  () => {
    const why = split.refused?.why
    if (!why) return
    const about = { first: nameAt(split.pair?.first ?? null), second: nameAt(split.pair?.second ?? null) }
    notify({ key: 'split', tone: 'info', icon: 'columns', title: t(`split.${why}.title`), text: t(`split.${why}.text`, about), timeout: 10000, testid: 'toast-split' })
  },
)

// A workspace that a view's filter stood at was deleted by someone else: the lists grew again, and the person is told why.
watch(
  () => scope.gone,
  (gone) => main && gone && notify({ key: 'workspace-gone', tone: 'info', icon: 'workspace', title: t('workspaces.gone.title', { name: gone.name }), text: t('workspaces.gone.text'), timeout: 15000, testid: 'toast-workspace-gone' }),
)

// What waits in the approval panel: the held commands, and the messages to agents that were not sent (held-messages.ts).
const holds = computed(() => services.holds.length + services.messages.length)
// The Sessions button counts the sessions that wait for the person (session-wait.ts: the group at the top of the panel),
// and all of them, quietly, when none does.
const waiting = computed(() => waitingKeys().length)
const sessionsTip = computed(() => (waiting.value ? t('sessions.waiting', { n: waiting.value, total: Math.max(waiting.value, remoteSessions().length) }) : t('sessions.entry')))
// The Incidents button counts every open incident; it has the attention colour only while one of them is very probably a
// real secret or has already reached something (incident-alert.ts), and while that cannot be told.
const incidentsUrgent = computed(() => services.incidents.open > 0 && services.incidentsUrgent !== 0)
const incidentsTip = computed(() => {
  const n = services.incidents.open
  if (!n) return t('incidents.entry')
  return services.incidentsUrgent ? t('incidents.entryTipUrgent', { n, urgent: services.incidentsUrgent }) : t('incidents.entryTip', { n })
})
// ---- the menu of tools
interface Tool {
  /** The entry's test id, and the id of its shortcut (keyboard.ts). */
  id: string
  keys: string
  icon: IconName
  label: string
  run: () => void
  count?: number
  countId?: string
  /** What the count means, where the number alone does not say it. */
  tip?: string
  attention?: boolean
  /** Whether the panel or the view is open; absent for what opens a tab or a dialog. */
  open?: boolean
}
const toolMenu = ref<InstanceType<typeof MenuButton> | null>(null)
// What opens a new tab is in the "+" beside the menu (NewTabMenu.vue).
const toolGroups = computed<{ title: string; tools: Tool[] }[]>(() => [
  {
    title: t('shell.panels'),
    tools: [
      { id: 'approvals-entry', keys: 'approvals', icon: 'shield', label: t('approvals.entry'), count: holds.value, countId: 'approvals-count', attention: holds.value > 0, open: services.panelOpen, run: () => toggleSide('approvals') },
      // All sessions, or those that wait for the person when there are any.
      { id: 'sessions-entry', keys: 'sessions', icon: 'sessions', label: t('sessions.entry'), count: waiting.value || remoteSessions().length, countId: 'sessions-count', tip: waiting.value ? sessionsTip.value : undefined, attention: waiting.value > 0, open: services.sessionsOpen, run: () => toggleSide('sessions') },
      { id: 'audit-entry', keys: 'audit', icon: 'list', label: t('audit.entry'), open: audit.open, run: () => showView('audit') },
      { id: 'incidents-entry', keys: 'incidents', icon: 'alertOctagon', label: t('incidents.entry'), count: services.incidents.open, countId: 'incidents-count', tip: services.incidents.open ? incidentsTip.value : undefined, attention: incidentsUrgent.value, open: inbox.open, run: () => showView('incidents') },
      // No count: nothing here waits for the person, and the number of open issues is never nought for long.
      { id: 'issues-entry', keys: 'issues', icon: 'issues', label: t('issues.entry'), open: issues.open, run: () => showView('issues') },
      // The count is the new hosts that wait for a system and what agents added. It never has the attention colour and
      // does not stand beside the menu: nothing stops and nothing is at risk while they wait, and a colour that is often
      // on takes the meaning from the approvals and incidents (as incident-alert.ts).
      { id: 'kb-entry', keys: 'knowledge', icon: 'layers', label: t('kb.entry'), count: systemsCount(), countId: 'kb-count', open: kb.open, run: () => showView('kb') },
    ],
  },
])
/** The menu closes first and gives the keyboard to its button, so that what the entry opens returns it there. */
function runTool(tool: Tool): void {
  toolMenu.value?.close()
  tool.run()
}
// The menu's last part (job-9etl): the settings, and "Log out" while an account is signed in. The keyboard shortcuts are
// not here: the status bar has them. Without a login (the developers' mode) and in the standalone mode there is no "Log out".
const canLogOut = computed(() => !app.state?.dev_no_login && !isStandalone())
function openSettings(): void {
  toolMenu.value?.close()
  ui.settingsOpen = true
}
function logOut(): void {
  toolMenu.value?.close(false)
  void api.logout().catch(() => {})
}
// A button beside the menu leaves when nothing is counted any more. Had it the keyboard, the menu's button takes it.
const besideMenu = computed(() => [holds.value > 0, waiting.value > 0, services.incidents.open > 0, away.value > 0].join())
watch(besideMenu, async () => {
  const had = (document.activeElement as HTMLElement | null)?.closest('[data-beside-menu]')
  await nextTick()
  if (had && !had.isConnected) (document.getElementById(MENU_ID) ?? toolbar.value?.querySelector('button'))?.focus()
  settleSoon()
})
watch(() => [holds.value, waiting.value, services.incidents.open, away.value, awayAsks.value].join(), settleSoon)

/** The key of a hold's notification: hold ids are each core's own. */
const holdKey = (h: { id: string; core?: string }) => `hold-${itemKey(h.core, h.id)}`

// ---- notifications for what happens while the user looks elsewhere

watch(
  () => services.holds.map((h) => holdKey(h.view)),
  (keys, before) => {
    // The main window tells of held commands; a window of tabs has a button that leads there.
    if (!main) return
    const old = new Set(before ?? [])
    for (const key of before ?? []) if (!keys.includes(key)) withdraw(key)
    for (const h of services.holds) {
      if (old.has(holdKey(h.view))) continue
      const title = t('toast.hold.title')
      // A new hold is announced assertively. The toast offers "Review", never "Approve": the decision is made in the
      // panel, where Refuse has the keyboard.
      if (side() === 'approvals') announce(title, 'assertive')
      else
        notify(
          { key: holdKey(h.view), tone: 'danger', icon: 'shield', title, text: h.view.menu ? menuLine(t, h.view.menu, shortCommand(h.view.command)) : shortCommand(h.view.command), code: !h.view.menu, from: holdFrom(t, h.view), testid: 'toast-hold', action: { label: t('toast.hold.review'), run: () => openSide('approvals'), testid: 'toast-hold-review' } },
          'assertive',
        )
    }
  },
  { immediate: true },
)

// A hold that ended without this person's decision (nobody answered, its agent ended, another window decided, ...).
if (main) watchHoldEnds(t, te)
if (main) watchMessages(t)

// ---- an agent's program ended by itself (job-4ga)
// A clean end (the user typed `/exit`: exit code 0) closes the tab, as the user would have. Any other end keeps the
// tab with the agent's last screen, and the bar above its terminal says how it ended and offers to close it
// (TerminalPanel.vue). What the user is told depends on whether they were looking at that terminal: if they were, the
// change is on screen and only announced for a screen reader; if not (another tab or a view is shown), a
// notification says it (ui-components/persistent-toast-notifications: a short one that goes by itself for the clean
// end, whose record stays in the audit log; one that stays, with "Show the tab", for the other, until the tab is
// looked at or closed). Nothing here takes the keyboard from where it is.
// What happens in the other tabs is marked on them (tab-news.ts).
watch(() => workspace.tabs.map((tab) => ({ tab, seen: lookedAt(tab), activity: started(tab) && agentOf(tab.session.id, tab.session.core) ? activityOf(tab) : null })), followTabs, { immediate: true, flush: 'sync' })
const endToast = (terminal: string, core?: string | null) => `agent-ended-${itemKey(core, terminal)}`
const settled = new Set<string>()

/** Closes the tab of an agent that ended cleanly; the keyboard goes where it goes when the user closes a tab. */
async function closeEnded(tab: Tab): Promise<void> {
  const holder = document.activeElement as HTMLElement | null
  const onItsTab = holder?.id === `tabbtn-${tab.key}`
  const inItsPanel = Boolean(holder?.closest(`[data-testid=panel-${tab.key}]`))
  const closing = closeTab(tab.key)
  await nextTick()
  // The keyboard was choosing tabs on this one: it stays in the strip, on the tab that is selected now (as after Delete).
  if (onItsTab) tablist.value?.querySelector<HTMLElement>('[aria-selected=true]')?.focus()
  // The keyboard was in its terminal: the terminal shown next takes it (TerminalPanel.vue). It was somewhere else (a
  // view, a side panel, another tab's button): the user did nothing, so it stays there.
  else if (!inItsPanel && holder && holder !== document.body) {
    requestAnimationFrame(() =>
      requestAnimationFrame(() => {
        if (holder.isConnected && document.activeElement !== holder) holder.focus()
      }),
    )
  }
  await closing
}

function showTab(tab: Tab): void {
  showView(null)
  select(tab)
}

watch(
  () => services.ended.map((e) => itemKey(e.core, e.conversation)),
  () => {
    for (const e of [...services.ended]) {
      const done = itemKey(e.core, e.conversation)
      if (settled.has(done)) continue
      settled.add(done)
      const tab = agentTabFor(e.terminal, e.core ?? null)
      if (!tab) {
        forgetEnded(e.terminal, e.core ?? null)
        continue
      }
      const cli = t(`agent.cli.${e.cli}`)
      const how = agentEndText(t, cli, e)
      const seen = lookedAt(tab)
      if (endedCleanly(e)) {
        const closed = e.directory ? t('agent.ended.tabClosedIn', { directory: e.directory }) : t('agent.ended.tabClosed')
        if (seen) announce(`${how} ${t('agent.ended.tabClosed')}`)
        else notify({ key: endToast(e.terminal, e.core), tone: 'info', icon: 'agent', title: t('agent.ended.toastClean', { cli }), text: closed, timeout: 12000, testid: 'toast-agent-ended' })
        void closeEnded(tab)
      } else if (seen) {
        announce(`${how} ${t('agent.ended.kept')}`)
      } else {
        notify({
          key: endToast(e.terminal, e.core),
          tone: 'warning',
          icon: 'alert',
          title: t('agent.ended.toastFailed', { cli }),
          text: `${how} ${t('agent.ended.keptToast')}`,
          testid: 'toast-agent-failed',
          action: { label: t('agent.ended.show'), run: () => showTab(tab), testid: 'toast-agent-show' },
        })
      }
    }
  },
  { immediate: true },
)

// The notification of an agent that did not end cleanly goes once its tab is looked at or closed.
watch(
  () => [shownKeys.value.join(), workspace.tabs.length],
  () => {
    for (const e of services.ended) {
      const tab = tabOfTerminal(e.terminal, e.core ?? null)
      if (tab && lookedAt(tab)) withdraw(endToast(e.terminal, e.core))
    }
    for (const toast of [...toasts]) {
      if (toast.testid === 'toast-agent-failed' && toast.key && !services.ended.some((e) => endToast(e.terminal, e.core) === toast.key)) withdraw(toast.key)
    }
  },
)

// A new incident: the count grows after the first reading (the count found at the login is not news).
let knownOpen: number | null = services.inboxRead ? services.incidents.open : null
watch(
  () => services.incidents.open,
  (n) => {
    if (n === 0) withdraw('incident')
    const before = knownOpen
    knownOpen = services.inboxRead ? n : null
    if (!main || before === null || n <= before) return
    notify(
      { key: 'incident', tone: 'warning', icon: 'alert', title: t('toast.incident.title'), text: t('toast.incident.text', { n }), timeout: 12000, action: { label: t('toast.incident.open'), run: () => showView('incidents') } },
      'polite',
    )
  },
)

// The approval panel shows the holds itself: their notifications go when it opens.
watch(
  () => services.panelOpen,
  (open) => {
    if (open) for (const h of services.holds) withdraw(holdKey(h.view))
  },
)

watch(
  () => services.sync?.state,
  (s, before) => {
    if (!s || !syncShown() || s === 'up_to_date' || s === 'sending' || s === 'stopped') {
      withdraw('sync')
      return
    }
    if (!main || before === undefined || s === before) return
    const v = services.sync!
    const text = s === 'halted' && v.halt ? t(`sync.halt.${v.halt}`) : t(`sync.say.${s}`)
    notify(
      { key: 'sync', tone: s === 'offline' ? 'warning' : 'danger', icon: s === 'offline' ? 'cloudOff' : 'ban', title: t('toast.sync.title', { state: t(`sync.state.${s}`) }), text, timeout: 12000, action: { label: t('toast.sync.open'), run: () => openSide('sync') } },
      'polite',
    )
  },
)
</script>

<template>
  <div class="shell" :data-side="side() ?? undefined">
    <header ref="topbar" class="topbar" :data-cramped="cramped">
      <h1 class="visually-hidden">{{ t('app.title') }}</h1>
      <div class="tabs-area" data-region="tabs" :data-drop="tabDrag.coming || undefined">
      <!-- Two tabs together, once there are two. Outside the list of tabs, so it stays when they scroll; a tab dropped on it stands first (tab-drag.ts). -->
      <SplitMenu v-if="paneTabs().length > 1" />
      <div
        ref="tablist"
        class="tabstrip"
        role="tablist"
        :aria-label="t('shell.tabs')"
        data-testid="tabs"
        :data-overflow="overflowing"
        :data-fade-start="fadeStart"
        :data-fade-end="fadeEnd"
        :data-edge-start="edgeStart"
        :style="{ '--strip-room': stripRoom ? `${stripRoom}px` : undefined, '--fade': overflowing ? `${fade}px` : undefined }"
        @scroll.passive="markEdges"
        @keydown="onTabKey"
        @wheel="onTabWheel"
      >
        <template v-for="tab in strip" :key="tab.key">
        <!-- The tab of a view: its name, the workspace its filter stands at, and the X; nothing runs in it. -->
        <div
          v-if="isViewTab(tab)"
          class="tab tab-page"
          :data-selected="tab.key === workspace.activeKey"
          :data-pair="inPair(split.pair, tab.key) ? (split.pair!.first === tab.key ? 'first' : 'second') : undefined"
          :data-shown="twoShown() && isShown(tab.key) ? 'true' : undefined"
          :data-page="tab.page"
          :data-testid="`tab-${tab.key}`"
          :title="viewTip(tab)"
          @auxclick="onTabAux($event, tab)"
          @contextmenu="onTabContext($event, tab)"
        >
          <button
            :id="`tabbtn-${tab.key}`"
            type="button"
            role="tab"
            class="tab-button"
            :data-key="tab.key"
            :aria-selected="tab.key === workspace.activeKey"
            :aria-controls="`${tab.page}-view`"
            aria-keyshortcuts="Delete"
            @click="select(tab)"
          >
            <Icon :name="VIEW_ENTRY[tab.page].icon" />
            <span class="tab-name">
              <span class="tab-title" data-testid="tab-title">{{ viewTitle(tab) }}</span>
              <span v-if="withOther(tab)" class="visually-hidden" data-testid="tab-with">, {{ withOther(tab) }}</span>
              <span v-if="viewScope(tab)" class="tab-core" data-testid="tab-scope"><span class="visually-hidden">, {{ t('workspaces.filter.label') }}: </span>{{ viewScope(tab) }}</span>
            </span>
          </button>
          <span
            class="tab-close"
            aria-hidden="true"
            :title="withKeys(t('shell.closeView', { view: viewTitle(tab) }), 'closeTab')"
            :data-testid="`close-${tab.key}`"
            @click.stop="closeTabByPerson(tab.key)"
          ><Icon name="x" /></span>
        </div>
        <div
          v-else
          class="tab"
          :data-selected="tab.key === workspace.activeKey"
          :data-pair="inPair(split.pair, tab.key) ? (split.pair!.first === tab.key ? 'first' : 'second') : undefined"
          :data-shown="twoShown() && isShown(tab.key) ? 'true' : undefined"
          :data-ended="endedTab(tab)"
          :data-link-down="tabLinkDown(tab) || undefined"
          :data-core="tabCore(tab) ?? undefined"
          :data-asking="askingOf(tab) ?? undefined"
          :data-person-asks="personAsks(tab) ? 'true' : undefined"
          :data-wants="wants(tab) || undefined"
          :data-slot="hasSlot(tab) || undefined"
          :data-short="shortTitle(tab) || undefined"
          :data-flagged="Boolean(askingOf(tab)) || Boolean(personAsks(tab)) || Boolean(connectAsks(tab)) || personWith(tab) || guardOf(tab) === 'not_guarded' || tabLinkDown(tab) || Boolean(endOf(tab)) || controlled(tab)"
          :data-testid="`tab-${tab.key}`"
          :title="tip(tab)"
          @auxclick="onTabAux($event, tab)"
          @contextmenu="onTabContext($event, tab)"
        >
          <button
            :id="`tabbtn-${tab.key}`"
            type="button"
            role="tab"
            class="tab-button"
            :data-key="tab.key"
            :aria-selected="tab.key === workspace.activeKey"
            :aria-controls="`panel-${tab.key}`"
            aria-keyshortcuts="F2 Delete"
            @click="onTabClick(tab)"
            @dblclick="onTabDouble(tab)"
          >
            <CliMark v-if="tabCli(tab)" :cli="tabCli(tab)!" />
            <Icon v-else :name="tabIcon(tab)" />
            <span class="tab-name">
              <!-- A long title comes in two parts, so the selected tab can cut its middle (components.css); assistive
                   technology gets the whole name in one piece. -->
              <template v-if="longTitle(tab)">
                <span class="visually-hidden">{{ title(tab) }}</span>
                <span class="tab-title" aria-hidden="true" data-testid="tab-title"><span class="tab-title-start">{{ longTitle(tab)!.start }}</span><span class="tab-title-end">{{ longTitle(tab)!.end }}</span></span>
              </template>
              <span v-else class="tab-title" data-testid="tab-title">{{ title(tab) }}</span>
              <!-- What the tab really is, or its program's title (tab-name.ts); and the tab it is kept together with. -->
              <span v-if="tabDetail(t, tab)" class="visually-hidden" data-testid="tab-real">, {{ tabDetail(t, tab) }}</span>
              <span v-if="withOther(tab)" class="visually-hidden" data-testid="tab-with">, {{ withOther(tab) }}</span>
              <!-- The tab's core, when tabs name their core (cores.ts `coreTag`): a quiet second part of the name. -->
              <span v-if="tagOf(tab)" class="tab-core" data-testid="tab-core"><span class="visually-hidden">, {{ t('cores.tag.line', { core: tagOf(tab) }) }}</span><span aria-hidden="true">{{ tagOf(tab) }}</span></span>
            </span>
            <!-- A web tab whose browser runs on this computer: a word, never colour alone. -->
            <span v-if="localBrowser(tab)" class="tab-local" :data-testid="`tab-local-${tab.key}`"><span class="visually-hidden">, {{ t('web.local.tabLabel') }}</span><span aria-hidden="true">{{ t('web.local.tab') }}</span></span>
            <!-- Its mark (markOf). What waits for the person is drawn stronger, since the answer is in the tab. -->
            <span
              v-if="markOf(tab)"
              class="badge tab-flag"
              :class="{ 'tab-flag-asking': markOf(tab)!.id === 'asking' || markOf(tab)!.id === 'person-asks', 'tab-flag-slot': markOf(tab)!.slot, 'tab-flag-brief': markOf(tab)!.slot || (markOf(tab)!.id === 'link-down' && tagOf(tab)) }"
              :data-tone="markOf(tab)!.tone"
              :data-mark="markOf(tab)!.id"
              :data-testid="`tab-${markOf(tab)!.id}-${tab.key}`"
              :data-asking="markOf(tab)!.asking"
            ><StateIcon :name="markOf(tab)!.icon" /><span class="tab-flag-label">{{ markOf(tab)!.label }}</span></span>
            <!-- The place of the mark of a tab that can get one, so nothing moves when it does. -->
            <span v-else-if="hasSlot(tab)" class="tab-flag tab-flag-slot" aria-hidden="true" />
          </button>
          <!-- Pointer only: the keyboard closes the focused tab with Delete, or the shown one with Ctrl+Shift+W. -->
          <span
            class="tab-close"
            aria-hidden="true"
            :title="withKeys(t('terminal.close'), 'closeTab')"
            :data-testid="`close-${tab.key}`"
            @click.stop="closeTabByPerson(tab.key)"
          ><Icon name="x" /></span>
        </div>
        </template>
      </div>
      <TabNameField v-if="named" :key="named.key" :tab="named" />
      <!-- More tabs than fit: every tab by its whole name. Shown only then, so a few tabs have the whole strip. -->
      <MenuButton
        v-if="overflowing"
        ref="tabMenu"
        class="tab-list"
        :tip="t(hiddenAsks ? 'shell.tabListAsks' : 'shell.tabList', { n: strip.length })"
        :label="t(hiddenAsks ? 'shell.tabListAsks' : 'shell.tabList', { n: strip.length })"
        :button-class="hiddenAsks ? 'btn tool tab-list-button tab-list-asks' : 'btn tool tab-list-button'"
        button-testid="tab-list"
        menu-testid="tab-list-menu"
      >
        <!-- The message stands in the arrow's place: a wider button would change the strip's room while the strip settles. -->
        <template #button><span class="tab-list-count">{{ strip.length }}</span><Icon :name="hiddenAsks ? 'message' : 'chevronDown'" /></template>
        <button
          v-for="tab in strip"
          :key="tab.key"
          type="button"
          class="menu-item tab-list-item"
          data-menu-item
          role="menuitemradio"
          :aria-checked="tab.key === workspace.activeKey"
          data-testid="tab-list-item"
          :data-key="tab.key"
          @click="chooseTab(tab)"
        >
          <template v-if="isViewTab(tab)">
            <Icon :name="VIEW_ENTRY[tab.page].icon" />
            <span class="tab-list-name">{{ viewTitle(tab) }}<span v-if="viewScope(tab)" class="muted"> · {{ viewScope(tab) }}</span></span>
          </template>
          <template v-else>
            <CliMark v-if="tabCli(tab)" :cli="tabCli(tab)!" />
            <Icon v-else :name="tabIcon(tab)" />
            <span class="tab-list-name">{{ title(tab) }}<span v-if="tabDetail(t, tab)" class="muted"> · {{ tabDetail(t, tab) }}</span><span v-if="tagOf(tab)" class="muted"> · {{ tagOf(tab) }}</span></span>
            <span v-if="markOf(tab)" class="badge tab-list-mark" :data-tone="markOf(tab)!.tone" :data-mark="markOf(tab)!.id"><StateIcon :name="markOf(tab)!.icon" />{{ markOf(tab)!.label }}{{ markOf(tab)!.id === 'working' && workingFor(tab) ? ` · ${workingFor(tab)}` : '' }}</span>
          </template>
        </button>
      </MenuButton>
      </div>
      <!-- A window of tabs has no tool of its own while nothing waits: then no empty tray stands at its end. -->
      <div v-show="main || holds || away" ref="toolbar" class="toolbar" role="toolbar" :aria-label="t('shell.toolbar')" data-region="toolbar">
        <!-- Each stands here only while it counts something; its entry in the menu is always there. -->
        <button
          v-if="holds"
          v-tip="withKeys(t('approvals.entry'), 'approvals')"
          type="button"
          class="btn tool"
          data-beside-menu
          :data-attention="true"
          :aria-expanded="main ? services.panelOpen : undefined"
          :aria-controls="main ? 'approvals-panel' : undefined"
          aria-keyshortcuts="Control+Shift+A"
          data-testid="bar-approvals"
          @click="toggleSide('approvals')"
        >
          <Icon name="alert" /><span class="tool-label">{{ t('approvals.entry') }}</span>
          <span class="count" data-testid="bar-approvals-count">{{ holds }}</span>
        </button>
        <button
          v-if="main && waiting"
          v-tip="withKeys(sessionsTip, 'sessions')"
          type="button"
          class="btn tool"
          data-beside-menu
          :data-attention="true"
          :aria-expanded="services.sessionsOpen"
          aria-controls="sessions-panel"
          aria-keyshortcuts="Control+Shift+S"
          :aria-description="sessionsTip"
          data-testid="bar-sessions"
          @click="toggleSide('sessions')"
        >
          <Icon name="message" /><span class="tool-label">{{ t('sessions.entry') }}</span>
          <span class="count" data-testid="bar-sessions-count">{{ waiting }}</span>
        </button>
        <!-- A new tab: always here. -->
        <NewTabMenu v-if="main" />
        <!-- Tabs in windows of their own: the way to each, and back. -->
        <MenuButton
          v-if="away"
          ref="awayMenu"
          :tip="awayTip"
          :label="awayTip"
          :button-class="awayAsks ? 'btn tool tool-asks' : 'btn tool'"
          button-testid="bar-windows"
          menu-testid="bar-windows-items"
          menu-class="tool-menu"
          :button-attrs="{ 'data-beside-menu': '' }"
        >
          <template #button><Icon v-if="awayAsks" name="message" /><Icon v-else name="appWindow" /><span class="count" data-testid="bar-windows-count">{{ away }}</span></template>
          <TabsElsewhere menu @choose="awayMenu?.close()" />
        </MenuButton>
        <button
          v-if="main && services.incidents.open"
          v-tip="withKeys(incidentsTip, 'incidents')"
          type="button"
          class="btn tool tool-view"
          data-beside-menu
          :data-attention="incidentsUrgent"
          aria-keyshortcuts="Control+Shift+X"
          :aria-description="incidentsTip"
          data-testid="bar-incidents"
          @click="showView('incidents')"
        >
          <Icon name="alertOctagon" /><span class="tool-label">{{ t('incidents.entry') }}</span>
          <span class="count" data-testid="bar-incidents-count">{{ services.incidents.open }}</span>
        </button>
        <MenuButton
          v-if="main"
          ref="toolMenu"
          :tip="t('shell.menuTip')"
          :button-id="MENU_ID"
          button-class="btn tool"
          button-testid="bar-menu"
          menu-testid="bar-menu-items"
          menu-class="tool-menu"
          :button-attrs="{ 'data-region-entry': '' }"
        >
          <template #button><Icon name="menu" /><span>{{ t('shell.menu') }}</span></template>
          <template #head><AccountHead /></template>
          <div v-for="(group, i) in toolGroups" :key="i" role="group" :aria-label="group.title">
            <hr v-if="i" aria-hidden="true" class="menu-rule" />
            <div class="menu-title" aria-hidden="true">{{ group.title }}</div>
            <button
              v-for="tool in group.tools"
              :key="tool.id"
              type="button"
              class="menu-item"
              data-menu-item
              :role="tool.open === undefined ? 'menuitem' : 'menuitemcheckbox'"
              :aria-checked="tool.open"
              :aria-description="tool.tip"
              :data-attention="tool.attention || undefined"
              :data-testid="tool.id"
              @click="runTool(tool)"
            >
              <Icon :name="tool.icon" /><span class="menu-label">{{ tool.label }}</span>
              <span v-if="tool.count" class="count" :data-testid="tool.countId">{{ tool.count }}</span>
              <span class="menu-keys" aria-hidden="true">{{ keysOf(tool.keys) }}</span>
            </button>
          </div>
          <hr aria-hidden="true" class="menu-rule" />
          <button type="button" class="menu-item" data-menu-item role="menuitem" aria-haspopup="dialog" data-testid="settings-entry" @click="openSettings">
            <Icon name="sliders" /><span class="menu-label">{{ t('settings.entry') }}</span>
          </button>
          <button v-if="canLogOut" type="button" class="menu-item" data-menu-item role="menuitem" data-testid="logout-button" @click="logOut">
            <Icon name="logOut" /><span class="menu-label">{{ t('login.logout') }}</span>
          </button>
        </MenuButton>
      </div>
    </header>

    <!-- The bands under the top bar: the tools did not start (ToolsFailed.vue); the link to the core is down, or the core
         refused steps while no window was attached (CoreLinkBand.vue). -->
    <div
      ref="bands"
      v-more
      class="shell-bands"
      :role="bandsScroll ? 'region' : undefined"
      :aria-label="bandsScroll ? t('shell.bands') : undefined"
      :tabindex="bandsScroll ? 0 : undefined"
      data-testid="shell-bands"
    >
      <ToolsFailed v-if="main" />
      <CoreLinkBand />
    </div>

    <div class="workarea">
      <main ref="deck" class="deck" data-region="main" :data-view="view() ?? 'terminals'" :data-split="layout ?? undefined" :style="tracks" @focusin="toPane" @pointerdown.capture="toPane">
        <TerminalPanel v-for="tab in workspace.tabs" :key="tab.key" v-bind="pane(tab)">
          <PaneHead v-if="layout && isShown(tab.key)" :tab="tab" :tip="tip(tab)" :core="tagOf(tab)" />
        </TerminalPanel>
        <component :is="PANELS[tab.kind]" v-for="tab in workspace.desktops" :key="`${tab.key}:${tab.renewed ?? 0}`" v-bind="pane(tab)">
          <PaneHead v-if="layout && isShown(tab.key)" :tab="tab" :tip="tip(tab)" :core="tagOf(tab)" />
        </component>
        <SplitDivider v-if="layout" />
        <template v-if="main">
          <StartScreen v-if="plainStrip.length === 0 && !twoShown()" :inert="view() !== null" />
          <ViewPane v-for="(of, page) in VIEWS" :key="page" v-bind="viewPane(page)">
            <template #head><PaneHead v-if="paneOfView(page)" :tab="paneOfView(page)!" :tip="viewTip(paneOfView(page)!)" /></template>
            <component :is="of" />
          </ViewPane>
        </template>
        <!-- A window of tabs opens before its first tab is there. -->
        <div v-else-if="plainStrip.length === 0" class="center-screen"><LoadingState :label="t('tabWindow.starting')" :text="t('tabWindow.starting')" /></div>
      </main>
      <template v-if="main">
        <ApprovalPanel />
        <SessionsPanel />
        <SyncPanel v-if="syncShown()" />
      </template>
      <ToastRegion />
    </div>

    <StatusBar v-if="main" />
    <TabMenu ref="tabActions" />
    <TabDragMarks />
    <AgentProgramsDialog />
    <AgentStart v-if="ui.agentStartOpen" @close="closeAgentStart()" />
    <IssueDialogs v-if="main" />
    <WorkspacesDialog v-if="ui.workspacesOpen" />
    <ShortcutsDialog v-if="ui.shortcutsOpen" @close="ui.shortcutsOpen = false" />
    <!-- The direct connections (design direct-connect.md 15): one dialog at a time, each keyed so it opens fresh. -->
    <HostPicker v-if="connectUi.picker" />
    <ConnectDialog v-if="connectUi.connect" :key="connectUi.connect.key" :host-id="connectUi.connect.hostId" :entry="connectUi.connect.entry" :draft="connectUi.connect.draft" />
    <ConnectAddressDialog v-if="connectUi.address" :key="connectUi.address.key" :typed="connectUi.address.typed" :draft="connectUi.address.draft" />
    <AccessEntryDialog v-if="connectUi.entry" :key="connectUi.entry.key" :host-id="connectUi.entry.hostId" :protocol="connectUi.entry.protocol" :edit="connectUi.entry.edit" :back="connectUi.entry.back" />
    <AskAgentDialog v-if="connectUi.ask" :key="connectUi.ask.key" :host-id="connectUi.ask.hostId" />
  </div>
</template>
