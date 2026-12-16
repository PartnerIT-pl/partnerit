<script setup lang="ts">
// The workspace: one thin top bar, the work area and a status bar.
//   Top bar: the terminal tabs (a tablist); one toolbar in two groups, "New terminal" and "Start agent" next to the
//   tabs and, at the end, what opens beside or over the terminals (Approvals, Sessions, Audit, Incidents); the account
//   menu. The tools stay where they are when tabs open or close: the tab strip gives way, not the tools. Only when
//   the strip is down to its floor (the selected tab, readable) does the bar take two rows: the strip across the whole
//   window, the tools and the account under it (views.css); no tool is cut.
//   Work area: the terminals, or the audit or incidents view over them, with one side panel at its end.
//   Under the top bar, only when the application's tools did not start: what does not work, why, and Try again.
//   Status bar: a failed login renewal, the synchronisation indicator, the shortcut list.
// In the standalone work mode nothing of the synchronisation exists: no indicator, no panel, no notification.
// The keyboard model is in keyboard.ts.
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { activate, closeTab, isDesktop, openTab, stripTabs, tabCore, tabOfTerminal, workspace, type AnyTab, type Tab } from '../workspace'
import { coreLinkDown, coreTag, itemKey } from '../cores'
import { app } from '../state'
import { audit } from '../audit'
import { agentOf, askedInPage, displaySeen, endedCleanly, endedOf, forgetEnded, remoteSessions, services, sessionOf, syncShown, userHasControl } from '../services'
import { inbox } from '../inbox'
import { agentEndText } from '../text'
import { holdFrom, shortCommand, watchHoldEnds } from '../held-ends'
import { notify, announce, toasts, withdraw } from '../notify'
import { openSide, showView, side, toggleSide, toggleView, ui } from '../panels'
import { installShortcuts, withKeys } from '../keyboard'
import { useRoving } from '../roving'
import AccountBar from './AccountBar.vue'
import AgentStart from './AgentStart.vue'
import ApprovalPanel from './ApprovalPanel.vue'
import DesktopPanel from './DesktopPanel.vue'
import DisplayPanel from './DisplayPanel.vue'
import { displayLabel } from '../display'
import WebPanel from './WebPanel.vue'
import AuditView from './AuditView.vue'
import IncidentsView from './IncidentsView.vue'
import SessionsPanel from './SessionsPanel.vue'
import ShortcutsDialog from './ShortcutsDialog.vue'
import StatusBar from './StatusBar.vue'
import SyncPanel from './SyncPanel.vue'
import TerminalPanel from './TerminalPanel.vue'
import ToolsFailed from './ToolsFailed.vue'
import CoreLinkBand from './CoreLinkBand.vue'
import { linkDown } from '../link'
import EmptyState from './ui/EmptyState.vue'
import CliMark from './ui/CliMark.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import ToastRegion from './ui/ToastRegion.vue'
// The systems and the knowledge base (a separate block, so the imports above stay as they were).
import { kb } from '../kb'
import { view } from '../panels'
import { systemsCount } from '../registry'
import KbView from './KbView.vue'
import { askingOf } from '../ssh-questions'
import { connectUi } from '../access'
import { waitsForPerson } from '../session-control'
import { delegated, handover, heldByPerson, personRow, questionFor, type HandoverQuestion } from '../person-sessions'
import AccessEntryDialog from './AccessEntryDialog.vue'
import AskAgentDialog from './AskAgentDialog.vue'
import ConnectDialog from './ConnectDialog.vue'
import HostPicker from './HostPicker.vue'

const { t, te } = useI18n()
const tablist = ref<HTMLElement | null>(null)
const toolbar = ref<HTMLElement | null>(null)
let uninstall: (() => void) | null = null

// The first terminal opens by itself; the panel waits for the bundled core to be ready.
onMounted(() => {
  if (workspace.tabs.length === 0) openTab()
  uninstall = installShortcuts()
})
onBeforeUnmount(() => uninstall?.())

// The terminal tabs and the desktop tabs, in the order they were opened.
const strip = computed(() => stripTabs())
const title = (tab: AnyTab) =>
  isDesktop(tab)
    ? tab.kind === 'display'
      ? displayLabel(t, displaySeen(tab.name, tab.desktop.core))
      : t(tab.kind === 'web' ? 'web.view.title' : 'rdp.view.title', { name: tab.name })
    : tab.person
      ? (tab.person.name ?? tab.person.host)
      : tab.view
        ? t('sessions.view.title', { name: tab.view })
        : tab.agent
          ? t(`agent.cli.${tab.agent}`)
          : t('terminal.tabTitle', { n: tab.number })
/** A long title in two parts: the end is the last eight characters of the name with what the title adds in brackets. */
function longTitle(tab: AnyTab): { start: string; end: string } | null {
  const whole = title(tab)
  if (whole.length <= 24) return null
  const m = /^(.+?)(.{8}(?: \([^()]{1,16}\))?)$/u.exec(whole)
  return m ? { start: m[1], end: m[2] } : null
}
const iconOf = (tab: AnyTab): IconName =>
  isDesktop(tab) ? (tab.kind === 'web' ? 'globe' : tab.kind === 'display' ? 'appWindow' : 'monitor') : tab.view ? 'eye' : tab.agent ? 'agent' : 'terminal'
/** The CLI of an agent's tab, whose mark stands in place of the agent icon (cli-marks.ts); the name says it as text. */
const agentCliOf = (tab: AnyTab) => (isDesktop(tab) || tab.person || tab.view ? undefined : tab.agent)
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
const warningsOf = (tab: AnyTab) => (started(tab) ? (agentOf(tab.session.id, tab.session.core)?.launch_warnings.length ?? 0) : 0)
const endedTab = (tab: AnyTab) => (isDesktop(tab) ? tab.desktop.state.status === 'ended' : tab.session.state.status === 'ended')
/** A desktop tab whose session the user controls: the agents are paused there, which the strip keeps in sight. */
// A person's own desktop is under the person's control from the start: nothing for the strip to keep in sight there.
const controlled = (tab: AnyTab) => {
  if (!isDesktop(tab) || tab.desktop.state.status !== 'running') return false
  const row = sessionOf(tab.name, tab.kind, tab.desktop.core)
  return userHasControl(row) && !heldByPerson(row)
}
/** The person's own session shown in the tab (design direct-connect.md 6.4), once the core has named it. */
const personOf = (tab: AnyTab) => {
  if (isDesktop(tab)) return tab.kind === 'display' ? undefined : personRow(tab.kind, tab.name, tab.desktop.core)
  return tab.person?.name ? personRow('ssh', tab.person.name, tab.session.core) : undefined
}
/** An agent asks for the tab's session: the strip marks the tab, like an ssh question, since the answer is there. */
const personAsks = (tab: AnyTab): HandoverQuestion | undefined => {
  const row = personOf(tab)
  return row ? questionFor(row.kind, row.name, row.core) : undefined
}
/** The tab's session is the person's, handed to an agent: "With agent" stays in sight until it comes back. */
const personWith = (tab: AnyTab) => delegated(personOf(tab))
/** The link to the tab's own core is down and being linked again: the tab shows its last picture. */
const tabLinkDown = (tab: AnyTab) => {
  const core = tabCore(tab)
  return core === (app.state?.active_core ?? null) ? linkDown() : coreLinkDown(core)
}
/** A web tab whose browser runs on this computer (the opt-in local-browser mode): the tab says so in a word. */
const localBrowser = (tab: AnyTab) => isDesktop(tab) && tab.kind === 'web' && sessionOf(tab.name, 'web', tab.desktop.core)?.web?.placement === 'local'
/** The tab's core by its short name, when tabs name their core (cores.ts `coreTag`). */
const tagOf = (tab: AnyTab) => coreTag(t, tabCore(tab))
/** The tab's tooltip: an agent's tab also says where the agent works now, or how it ended. An inactive tab shows its
 *  mark as an icon alone, so the tooltip also carries the mark's words, each state on a line of its own: not guarded,
 *  waiting for the first message, the number of launch warnings (a tab shows one mark, the tooltip all of them). */
function tip(tab: AnyTab): string {
  const n = warningsOf(tab)
  const asking = askingOf(tab)
  const marks =
    (asking ? `\n${t(asking === 'question' ? 'prompt.tab.tip' : 'prompt.tab.noticeTip')}` : '') +
    (personAsks(tab) ? `\n${t('person.tab.asksTip')}` : '') +
    (personWith(tab) ? `\n${t('person.tab.withTip')}` : '') +
    (guardOf(tab) === 'not_guarded' ? `\n${t('agent.guard.notGuarded')}` : '') +
    (tabLinkDown(tab) && !endedTab(tab) ? `\n${t('coreLink.tabTip')}` : '') +
    (waitingOf(tab) ? `\n${t('agent.guard.waitingBadge')}` : '') +
    (n ? `\n${t('agent.warnings.show', { n })}` : '')
  const local = localBrowser(tab) ? `\n${t('web.local.tip')}` : ''
  const tag = tagOf(tab)
  const core = tag ? `\n${t('cores.tag.line', { core: tag })}` : ''
  const end = endOf(tab)
  if (end) return agentEndText(t, title(tab), end) + core + marks
  if (controlled(tab)) return `${title(tab)}: ${t('rdp.view.userTitle')}${core}${local}`
  const a = started(tab) ? agentOf(tab.session.id, tab.session.core) : undefined
  return (a ? t('agent.tabTip', { cli: title(tab), directory: a.current_directory }) : title(tab)) + core + local + marks
}
const tabOf = (el: HTMLElement) => stripTabs().find((x) => String(x.key) === el.dataset.key)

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
useRoving(toolbar, { items: 'button', focusgroup: 'toolbar wrap' })

function select(tab: AnyTab): void {
  activate(tab.key)
  requestAnimationFrame(() => (isDesktop(tab) ? tab.desktop.focus() : tab.session.focus()))
}

function onTabKey(e: KeyboardEvent): void {
  if (e.key !== 'Delete' || e.ctrlKey || e.altKey || e.metaKey) return
  const el = (e.target as HTMLElement).closest<HTMLElement>('[role=tab]')
  const tab = el && tabOf(el)
  if (!tab) return
  e.preventDefault()
  void closeTab(tab.key).then(() => {
    tablist.value?.querySelector<HTMLElement>('[aria-selected=true]')?.focus()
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
function onTabAux(e: MouseEvent, tab: AnyTab): void {
  if (e.button !== 1) return
  e.preventDefault()
  void closeTab(tab.key)
}

// More tabs than fit: the strip is marked, so its end is drawn as an edge (components.css), and the selected tab is
// kept whole in view, with its close button. That is settled again whenever the strip's layout changes: another tab
// is selected, a tab opens or closes, the window or the text size changes.
// Each end with tabs past it fades out (components.css); the marks follow the strip as it scrolls.
const overflowing = ref(false)
const fadeStart = ref(false)
const fadeEnd = ref(false)
// The fade is 2.5rem, narrower when the selected tab leaves less room beside it: a fade never covers the selected tab.
const FADE_REM = 2.5
const fade = ref(0)
let stripObserver: ResizeObserver | null = null
function markEdges(): void {
  const strip = tablist.value
  if (!strip) return
  // scrollLeft is negative in a right-to-left strip; its magnitude is the distance from the start either way.
  const from = Math.abs(strip.scrollLeft)
  const room = strip.scrollWidth - strip.clientWidth
  fadeStart.value = overflowing.value && from > 1
  fadeEnd.value = overflowing.value && from < room - 1
}
function settleStrip(): void {
  const strip = tablist.value
  if (!strip) return
  overflowing.value = strip.scrollWidth > strip.clientWidth + 1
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
  }
  markEdges()
}
// The bar is cramped when the tools on one row, the account and the strip's floor do not fit side by side: then the
// strip takes a row of its own and the tools wrap only if their row is still too short (views.css). Measured from the widths of the tools themselves, which do
// not change when they wrap, so the bar leaves the cramped state as soon as one row fits again.
const topbar = ref<HTMLElement | null>(null)
const cramped = ref(false)
const stripFloor = ref(0)
/** The width of a flex container's items laid on one row, with its gaps and padding. */
function rowWidth(el: HTMLElement): number {
  const s = getComputedStyle(el)
  const items = [...el.children].filter((c): c is HTMLElement => c instanceof HTMLElement && c.offsetWidth > 0 && getComputedStyle(c).position !== 'absolute')
  const gap = parseFloat(s.columnGap) || 0
  const own = (parseFloat(s.paddingLeft) || 0) + (parseFloat(s.paddingRight) || 0) + (parseFloat(s.borderLeftWidth) || 0) + (parseFloat(s.borderRightWidth) || 0)
  return own + Math.max(0, items.length - 1) * gap + items.reduce((sum, c) => sum + (c.classList.contains('toolbar-group') ? rowWidth(c) : c.offsetWidth), 0)
}
function settleBar(): void {
  const bar = topbar.value
  const strip = tablist.value
  const tools = toolbar.value
  if (!bar || !strip || !tools) return
  const s = getComputedStyle(bar)
  const room = bar.clientWidth - (parseFloat(s.paddingLeft) || 0) - (parseFloat(s.paddingRight) || 0)
  const gap = parseFloat(s.columnGap) || 0
  const account = bar.querySelector<HTMLElement>('.account')?.offsetWidth ?? 0
  const rem = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16
  const floor = Math.min(10 * rem, room / 2, strip.scrollWidth)
  stripFloor.value = Math.floor(floor)
  cramped.value = floor + rowWidth(tools) + account + 2 * gap > room + 0.5
}
const settleSoon = () =>
  requestAnimationFrame(() =>
    requestAnimationFrame(() => {
      settleBar()
      settleStrip()
    }),
  )
onMounted(() => {
  settleSoon()
  if (typeof ResizeObserver !== 'function' || !tablist.value) return
  stripObserver = new ResizeObserver(settleSoon)
  stripObserver.observe(tablist.value)
  if (topbar.value) stripObserver.observe(topbar.value)
  // A count that appears on a tool, or the account's name, widens the row the tools need.
  for (const el of topbar.value?.querySelectorAll<HTMLElement>('.toolbar button, .account') ?? []) stripObserver.observe(el)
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
watch(() => [workspace.activeKey, workspace.tabs.length, workspace.desktops.length, services.ended.length], settleSoon)
// So does the mark of a desktop the user takes control of.
watch(() => strip.value.map((tab) => controlled(tab)).join(), settleSoon)
// And the mark of a tab whose ssh asks a question.
watch(() => strip.value.map((tab) => askingOf(tab)).join(), settleSoon)
watch(() => strip.value.map((tab) => `${Boolean(personAsks(tab))}${personWith(tab)}`).join(), settleSoon)

const holds = computed(() => services.holds.length)
// The Sessions button counts the sessions that wait for the person (session-control.ts), and all of them, quietly, when
// none does. An agent's question may come from a core whose sessions are not listed, so the questions are added by name.
const waiting = computed(() => {
  const key = (kind: string, name: string, core: string | null | undefined) => itemKey(core, `${kind}:${name}`)
  const found = remoteSessions().filter((s) => waitsForPerson(s, s.kind === 'web' && Boolean(askedInPage(s.name, s.core ?? null))))
  return new Set([...found.map((s) => key(s.kind, s.name, s.core)), ...handover.questions.map((q) => key(q.protocol, q.session, q.core))]).size
})
const sessionsTip = computed(() => (waiting.value ? t('sessions.waiting', { n: waiting.value, total: Math.max(waiting.value, remoteSessions().length) }) : t('sessions.entry')))
/** The key of a hold's notification: hold ids are each core's own. */
const holdKey = (h: { id: string; core?: string }) => `hold-${itemKey(h.core, h.id)}`

// ---- notifications for what happens while the user looks elsewhere

watch(
  () => services.holds.map((h) => holdKey(h.view)),
  (keys, before) => {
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
          { key: holdKey(h.view), tone: 'danger', icon: 'shield', title, text: shortCommand(h.view.command), code: true, from: holdFrom(t, h.view), testid: 'toast-hold', action: { label: t('toast.hold.review'), run: () => openSide('approvals'), testid: 'toast-hold-review' } },
          'assertive',
        )
    }
  },
  { immediate: true },
)

// A hold that ended without this person's decision (nobody answered, its agent ended, another window decided, ...).
watchHoldEnds(t, te)

// ---- an agent's program ended by itself (job-4ga)
// A clean end (the user typed `/exit`: exit code 0) closes the tab, as the user would have. Any other end keeps the
// tab with the agent's last screen, and the bar above its terminal says how it ended and offers to close it
// (TerminalPanel.vue). What the user is told depends on whether they were looking at that terminal: if they were, the
// change is on screen and only announced for a screen reader; if not (another tab, or a view over the terminals), a
// notification says it (ui-components/persistent-toast-notifications: a short one that goes by itself for the clean
// end, whose record stays in the audit log; one that stays, with "Show the tab", for the other, until the tab is
// looked at or closed). Nothing here takes the keyboard from where it is.
const lookedAt = (tab: Tab) => tab.key === workspace.activeKey && !audit.open && !inbox.open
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
      const tab = tabOfTerminal(e.terminal, e.core ?? null)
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
  () => [workspace.activeKey, workspace.tabs.length, audit.open, inbox.open],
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
    if (before === null || n <= before) return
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
    if (before === undefined || s === before) return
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
    <header ref="topbar" class="topbar" :data-cramped="cramped" :style="cramped ? { '--strip-floor': `${stripFloor}px` } : undefined">
      <h1 class="visually-hidden">{{ t('app.title') }}</h1>
      <div
        ref="tablist"
        class="tabstrip"
        role="tablist"
        :aria-label="t('shell.tabs')"
        data-testid="tabs"
        data-region="tabs"
        :data-overflow="overflowing"
        :data-fade-start="fadeStart"
        :data-fade-end="fadeEnd"
        :style="overflowing ? { '--fade': `${fade}px` } : undefined"
        @scroll.passive="markEdges"
        @keydown="onTabKey"
        @wheel="onTabWheel"
      >
        <div
          v-for="tab in strip"
          :key="tab.key"
          class="tab"
          :data-selected="tab.key === workspace.activeKey"
          :data-ended="endedTab(tab)"
          :data-link-down="tabLinkDown(tab) || undefined"
          :data-core="tabCore(tab) ?? undefined"
          :data-asking="askingOf(tab) ?? undefined"
          :data-person-asks="personAsks(tab) ? 'true' : undefined"
          :data-flagged="Boolean(askingOf(tab)) || Boolean(personAsks(tab)) || personWith(tab) || guardOf(tab) === 'not_guarded' || tabLinkDown(tab) || Boolean(endOf(tab)) || controlled(tab) || warningsOf(tab) > 0 || waitingOf(tab)"
          :data-testid="`tab-${tab.key}`"
          :title="tip(tab)"
          @auxclick="onTabAux($event, tab)"
        >
          <button
            :id="`tabbtn-${tab.key}`"
            type="button"
            role="tab"
            class="tab-button"
            :data-key="tab.key"
            :aria-selected="tab.key === workspace.activeKey"
            aria-keyshortcuts="Delete"
            @click="select(tab)"
          >
            <CliMark v-if="agentCliOf(tab)" :cli="agentCliOf(tab)!" />
            <Icon v-else :name="iconOf(tab)" />
            <!-- A long title comes in two parts, so the selected tab can cut its middle (components.css); assistive
                 technology gets the whole name in one piece. -->
            <template v-if="longTitle(tab)">
              <span class="visually-hidden">{{ title(tab) }}</span>
              <span class="tab-title" aria-hidden="true" data-testid="tab-title"><span class="tab-title-start">{{ longTitle(tab)!.start }}</span><span class="tab-title-end">{{ longTitle(tab)!.end }}</span></span>
            </template>
            <span v-else class="tab-title" data-testid="tab-title">{{ title(tab) }}</span>
            <!-- The tab's core, when tabs name their core (cores.ts `coreTag`): a quiet second part of the name. -->
            <!-- A web tab whose browser runs on this computer: a word, never colour alone. -->
            <span v-if="localBrowser(tab)" class="tab-local" :data-testid="`tab-local-${tab.key}`"><span class="visually-hidden">, {{ t('web.local.tabLabel') }}</span><span aria-hidden="true">{{ t('web.local.tab') }}</span></span>
            <span v-if="tagOf(tab)" class="tab-core" data-testid="tab-core"><span class="visually-hidden">, {{ t('cores.tag.line', { core: tagOf(tab) }) }}</span><span aria-hidden="true">{{ tagOf(tab) }}</span></span>
            <!-- Its ssh asks a question, or waits for a security key: the first mark, since the person has to go there
                 (ssh-questions.ts; the question itself is on the tab, TabQuestion.vue). -->
            <span
              v-if="askingOf(tab)"
              class="badge tab-flag tab-flag-asking"
              data-tone="info"
              :data-testid="`tab-asking-${tab.key}`"
              :data-asking="askingOf(tab)"
            ><Icon :name="askingOf(tab) === 'question' ? 'lock' : 'key'" /><span class="tab-flag-label">{{ t(askingOf(tab) === 'question' ? 'prompt.tab.short' : 'prompt.tab.noticeShort') }}</span></span>
            <!-- An agent asks for the person's session in this tab (HandoverQuestion.vue is under the tab's bar). -->
            <span
              v-else-if="personAsks(tab)"
              class="badge tab-flag tab-flag-asking"
              data-tone="info"
              :data-testid="`tab-person-asks-${tab.key}`"
            ><Icon name="agent" /><span class="tab-flag-label">{{ t('person.tab.asks') }}</span></span>
            <span
              v-else-if="guardOf(tab) === 'not_guarded'"
              class="badge tab-flag"
              data-tone="danger"
              :data-testid="`tab-unguarded-${tab.key}`"
            ><Icon name="shieldOff" /><span class="tab-flag-label">{{ t('agent.guard.notGuardedShort') }}</span></span>
            <!-- The link to the core is down: what the tab shows is the last picture (CoreLinkBand.vue says more). -->
            <span
              v-else-if="tabLinkDown(tab) && !endedTab(tab)"
              class="badge tab-flag"
              data-tone="warning"
              :data-testid="`tab-link-down-${tab.key}`"
            ><Icon name="refresh" /><span class="tab-flag-label">{{ t('coreLink.tab') }}</span></span>
            <span
              v-else-if="endOf(tab)"
              class="badge tab-flag"
              data-tone="warning"
              :data-testid="`tab-ended-${tab.key}`"
            ><Icon name="alert" /><span class="tab-flag-label">{{ t('agent.ended.short') }}</span></span>
            <span
              v-else-if="personWith(tab)"
              class="badge tab-flag"
              data-tone="warning"
              :data-testid="`tab-person-with-${tab.key}`"
            ><Icon name="agent" /><span class="tab-flag-label">{{ t('person.tab.with') }}</span></span>
            <span
              v-else-if="controlled(tab)"
              class="badge tab-flag"
              data-tone="warning"
              :data-testid="`tab-control-${tab.key}`"
            ><Icon name="keyboard" /><span class="tab-flag-label">{{ t('rdp.view.userShort') }}</span></span>
            <span
              v-else-if="warningsOf(tab)"
              class="badge tab-flag"
              data-tone="warning"
              :data-testid="`tab-warnings-${tab.key}`"
            ><Icon name="alert" /><span class="tab-flag-label">{{ t('agent.warnings.short') }}</span></span>
            <span
              v-else-if="waitingOf(tab)"
              class="badge tab-flag"
              data-tone="neutral"
              :data-testid="`tab-waiting-${tab.key}`"
            ><Icon name="message" /><span class="tab-flag-label">{{ t('agent.guard.waitingShort') }}</span></span>
          </button>
          <!-- Pointer only: the keyboard closes the focused tab with Delete, or the shown one with Ctrl+Shift+W. -->
          <span
            class="tab-close"
            aria-hidden="true"
            :title="withKeys(t('terminal.close'), 'closeTab')"
            :data-testid="`close-${tab.key}`"
            @click.stop="closeTab(tab.key)"
          ><Icon name="x" /></span>
        </div>
      </div>
      <div ref="toolbar" class="toolbar" role="toolbar" :aria-label="t('shell.toolbar')" data-region="toolbar">
        <div class="toolbar-group" role="group" :aria-label="t('shell.create')">
          <button
            v-tip="withKeys(t('terminal.new'), 'newTerminal')"
            type="button"
            class="btn tool btn-icon"
            data-testid="new-terminal"
            aria-keyshortcuts="Control+Shift+T"
            @click="openTab()"
          ><Icon name="plus" /><span class="visually-hidden">{{ t('terminal.new') }}</span></button>
          <button
            v-tip="withKeys(t('agent.start.entry'), 'startAgent')"
            type="button"
            class="btn tool"
            data-testid="start-agent"
            aria-keyshortcuts="Control+Shift+N"
            aria-haspopup="dialog"
            @click="ui.agentStartOpen = true"
          >
            <Icon name="agent" /><span class="tool-label">{{ t('agent.start.entry') }}</span>
          </button>
        </div>
        <div class="toolbar-group toolbar-end" role="group" :aria-label="t('shell.panels')">
          <button
            v-tip="withKeys(t('approvals.entry'), 'approvals')"
            type="button"
            class="btn tool"
            :data-attention="holds > 0"
            :aria-expanded="services.panelOpen"
            aria-controls="approvals-panel"
            aria-keyshortcuts="Control+Shift+A"
            data-testid="approvals-entry"
            @click="toggleSide('approvals')"
          >
            <Icon :name="holds > 0 ? 'alert' : 'shield'" /><span class="tool-label">{{ t('approvals.entry') }}</span>
            <span v-if="holds" class="count" data-testid="approvals-count">{{ holds }}</span>
          </button>
          <button
            v-tip="withKeys(sessionsTip, 'sessions')"
            type="button"
            class="btn tool"
            :data-attention="waiting > 0"
            :aria-expanded="services.sessionsOpen"
            aria-controls="sessions-panel"
            aria-keyshortcuts="Control+Shift+S"
            :aria-description="waiting ? sessionsTip : undefined"
            data-testid="sessions-entry"
            @click="toggleSide('sessions')"
          >
            <Icon :name="waiting ? 'message' : 'sessions'" /><span class="tool-label">{{ t('sessions.entry') }}</span>
            <span v-if="waiting || remoteSessions().length" class="count" data-testid="sessions-count">{{ waiting || remoteSessions().length }}</span>
          </button>
          <button
            v-tip="withKeys(t('audit.entry'), 'audit')"
            type="button"
            class="btn tool"
            :aria-expanded="audit.open"
            aria-controls="audit-view"
            aria-keyshortcuts="Control+Shift+L"
            data-testid="audit-entry"
            @click="toggleView('audit')"
          >
            <Icon name="list" /><span class="tool-label">{{ t('audit.entry') }}</span>
          </button>
          <button
            v-tip="withKeys(t('incidents.entry'), 'incidents')"
            type="button"
            class="btn tool"
            :data-attention="services.incidents.open > 0"
            :aria-expanded="inbox.open"
            aria-controls="incidents-view"
            aria-keyshortcuts="Control+Shift+X"
            data-testid="incidents-entry"
            @click="toggleView('incidents')"
          >
            <Icon name="key" /><span class="tool-label">{{ t('incidents.entry') }}</span>
            <span v-if="services.incidents.open" class="count" data-testid="incidents-count">{{ services.incidents.open }}</span>
          </button>
          <!-- The systems and the knowledge base; the count is the new hosts that wait for a system and what agents added. -->
          <button
            v-tip="withKeys(t('kb.entry'), 'knowledge')"
            type="button"
            class="btn tool"
            :data-attention="systemsCount() > 0"
            :aria-expanded="kb.open"
            aria-controls="kb-view"
            aria-keyshortcuts="Control+Shift+K"
            data-testid="kb-entry"
            @click="toggleView('kb')"
          >
            <Icon name="layers" /><span class="tool-label">{{ t('kb.entry') }}</span>
            <span v-if="systemsCount()" class="count" data-testid="kb-count">{{ systemsCount() }}</span>
          </button>
        </div>
      </div>
      <AccountBar />
    </header>

    <!-- The bands under the top bar: the tools did not start (ToolsFailed.vue); the link to the core is down, or the core
         refused steps while no window was attached (CoreLinkBand.vue). -->
    <div
      ref="bands"
      class="shell-bands"
      :role="bandsScroll ? 'region' : undefined"
      :aria-label="bandsScroll ? t('shell.bands') : undefined"
      :tabindex="bandsScroll ? 0 : undefined"
      data-testid="shell-bands"
    >
      <ToolsFailed />
      <CoreLinkBand />
    </div>

    <div class="workarea">
      <main class="deck" data-region="main" :data-view="view() ?? 'terminals'">
        <TerminalPanel v-for="tab in workspace.tabs" :key="tab.key" :tab="tab" :active="tab.key === workspace.activeKey" />
        <template v-for="tab in workspace.desktops" :key="tab.key">
          <WebPanel v-if="tab.kind === 'web'" :tab="tab" :active="tab.key === workspace.activeKey" />
          <DisplayPanel v-else-if="tab.kind === 'display'" :key="`${tab.key}:${tab.renewed ?? 0}`" :tab="tab" :active="tab.key === workspace.activeKey" />
          <DesktopPanel v-else :tab="tab" :active="tab.key === workspace.activeKey" />
        </template>
        <EmptyState v-if="strip.length === 0" icon="terminal" class="deck-empty">
          {{ t('terminal.none') }}
          <template #action>
            <button type="button" class="btn btn-primary" @click="openTab()"><Icon name="plus" />{{ t('terminal.new') }}</button>
          </template>
        </EmptyState>
        <AuditView />
        <IncidentsView />
        <KbView />
      </main>
      <ApprovalPanel />
      <SessionsPanel />
      <SyncPanel v-if="syncShown()" />
      <ToastRegion />
    </div>

    <StatusBar />
    <AgentStart v-if="ui.agentStartOpen" @close="ui.agentStartOpen = false" />
    <ShortcutsDialog v-if="ui.shortcutsOpen" @close="ui.shortcutsOpen = false" />
    <!-- The direct connections (design direct-connect.md 15): one dialog at a time, each keyed so it opens fresh. -->
    <HostPicker v-if="connectUi.picker" />
    <ConnectDialog v-if="connectUi.connect" :key="connectUi.connect.key" :host-id="connectUi.connect.hostId" :entry="connectUi.connect.entry" />
    <AccessEntryDialog v-if="connectUi.entry" :key="connectUi.entry.key" :host-id="connectUi.entry.hostId" :protocol="connectUi.entry.protocol" :edit="connectUi.entry.edit" :back="connectUi.entry.back" />
    <AskAgentDialog v-if="connectUi.ask" :key="connectUi.ask.key" :host-id="connectUi.ask.hostId" />
  </div>
</template>
