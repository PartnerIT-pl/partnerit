<script setup lang="ts">
// The sessions panel (the counterpart of the owner's `ai-sesje` mod): every remote session of the window with the
// agent that holds it and what it is doing, the background jobs, and the actions per session; and the agents of this
// window. Summaries only: no command output is in the data.
//
// Rows are keyed by kind and name (an SSH and an RDP session may share a name, a VNC session and its tunnel always do),
// and each kind calls its own commands:
//   - SSH: Show (a read-only terminal tab), Audit, Take control / Give back control, Disconnect;
//   - RDP and VNC: Show (a desktop tab), Audit, Take control / Give back control, Hand over (the lease
//     goes to one of the window's agents, also from another conversation: the click is the consent the original's
//     takeover asked for), Disconnect. Disconnect asks first, for every kind.
// A web row (`kind` web: an agent's browser session) shows the page: its title and address, what the agent opened it
// for, how many tabs it has, a script dialog that waits for an answer and an agent's request the user is doing in the
// page; its actions are those of a desktop, with "Show" opening the page in a tab (WebPanel.vue). When no
// Chromium-family browser is installed, the panel says so at its top and names what to install (`web_status`, read
// whenever the panel opens): the agents cannot open web pages until one is.
// A web row whose browser runs on this computer (the opt-in local-browser mode, `web.placement` local) says so on a line
// of its own, in words with an icon; while the link to its core is down and being linked again, a warning under it says
// that the agents' calls on the page are refused until the link is back (`web_window_detached`).
// A VNC row says how the session is protected, in words and with an icon, never by colour alone: through an SSH tunnel
// (encrypted up to the SSH host), or a warning for a direct connection (VNC encrypts nothing) and a stronger one for a
// server without a password. Its SSH tunnel is shown inside the row, as part of the session (ui-components/card: one
// article per item, the parts in reading order); a tunnel whose VNC session does not exist yet (the password question
// is still open) is a row of its own with only the audit in its menu: it ends with its session. The tunnel's local end is a Unix socket
// in the private runtime directory on Unix (job-rrg.3), a long path that says nothing at a glance: the row calls it a
// private socket and keeps the path, selectable for copying, in a closed disclosure and in the tooltip
// (content-first-noise-reduction); on Windows it is `127.0.0.1:<port>`, short enough to be shown as it is.
// A web row reached through a tunnel (job-2ona: an SSH host, a Kubernetes forward, AWS Session Manager, Google Cloud IAP or
// Azure Bastion, web-ways.ts) says so on a visible line: the kind of tunnel, what it goes through and what it reaches, and
// that it closed once the session has ended. Its tunnel row is shown inside it, as a VNC row's is; a tunnel whose web session
// is not there yet (the tunnel opens first) is a row of its own that says the page opens once the tunnel is ready, or that
// a tunnel the core runs itself is still being opened (`CONNECTING`; its local end is not known yet). Its menu has the
// session's audit and, for a tunnel the core runs, the way to stop it; the SSH layer's tunnels end with their session, and
// the core has no command for one that stands alone.
// While the core restarts a web session's tunnel the row says so for a short time (web-ways.ts `noteRestarts`). A web session
// that is gone because its tunnel failed or ended keeps its row for a few minutes (session-control.ts `isKept`): it says
// why and what the person can do; there is nothing to show or to control in it, so its one button is Dismiss.
// A display session (a desktop the core keeps for programs with a graphical interface: the person's, or an agent's
// conversation's) has a row after the sessions: the programs started in it by name, whose programs they are, its
// display and size, how many programs the agents started in it, its state (a disconnected or locked Windows session is said in words), and where it is shown
// now (a tab, a separate window, or nowhere). "Show" opens it where the person chose for its programs before, a tab
// the first time; moving it is done in the view itself.
// An empty display (no program has a window on it, `windows` none) is no card: with every agent of a remote core there is
// one, black, beside the sessions the person looks for. All of them are one closed line under the cards, not hidden: it
// says where a program that should have a window would appear. A display becomes a card when a program opens a window.
// A card is titled with the machine's name, and with the address beside it when that does not plainly belong to the name
// or two cards have the same (session-title.ts). An agent's card is titled like its tab, with the tab's number, and its
// first button shows that tab.
// Who has control is said once in a row, by its badge (session-control.ts `controlOf`): the person, the agent by its name,
// or nobody yet. Under it, quieter, why: the agents are paused and since when, the agent that waits and how long it keeps
// the session, or whose session it is. What an SSH shell is doing (busy, blocked) stands beside the badge as a fact of
// its own. The warning edge marks a row only while agents are paused, so never on the person's own session.
// A person's own session (design direct-connect.md 6.4; owner's decisions 3 and 10): the person has control from the
// start; "Requested by <agent>" while an agent's question is open (the question is in the row, under that line,
// HandoverQuestion.vue), "Handed over by you" once an agent has it. Its actions: Show (its tab), Audit, Take back while
// it is handed over (and the existing pause for a short intervention), Disconnect. There is no "Hand over" for
// it: a hand-over starts only with an agent's request.
// What waits for the person comes first, in a group of its own with its number (session-wait.ts: the same as the Sessions
// button counts): whether a session's machine is a known host (HostQuestion.vue), an agent's question for a session, a request the person does in the page, a session an agent paused and
// left to them. Each says at its top what is needed and from whom. Opening the panel puts the keyboard on that group's
// heading. A row does not change its place while the keyboard or the pointer is in the list: until then a session that
// begins or stops waiting keeps its place, the heading counts it and says when it stands further down, and it moves once
// the person has left the list or opens the panel again.
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { timeOfDay } from '../datetime'
import { api, asApiError, type AgentView, type SessionHolder, type SessionRow, type TunnelEnds } from '../api'
import { withKeys } from '../keyboard'
import { noteRestarts, restartShown, rowTunnel, tunnelEndText, tunnelLine, tunnelRestartText, type RestartsSeen, type RowTunnel } from '../web-ways'
import { announce } from '../notify'
import { closeSide, showView } from '../panels'
import { askedInPage, displayPlaceOf, finishAskedInPage, isDesktopKind, readWebStatus, services, type ControlKind } from '../services'
import { displayLabel, displayOwner, hasPrograms, programNames, showDisplay } from '../display'
import type { DisplayView } from '../api'
import { errorText, formatTime, notGuardedWhy, pathParts } from '../text'
import { activate, displayTab, openDesktopTab, openPersonView, openPowerShell, openSessionTab, personTabOf, startedTabOf } from '../workspace'
import { connectUi } from '../access'
import { coreLinkDown, coreTag, itemKey } from '../cores'
import { linkDown } from '../link'
import { app } from '../state'
import { warningParts } from '../launch-texts.ts'
import { delegated, isPerson, personApi, personState, questionFor, questionKey, type PersonKind, type TerminalKind } from '../person-sessions'
import { protocolName } from '../access-text'
import { askerWords, holderWords } from '../person-text'
import { canStart, runs, stateIcon, stateWords } from '../powershell-text'
import { controlOf, isKept, shellOf, type SessionControl, type ShellState } from '../session-control'
import { looseQuestions, sessionKey, waitingKeys, waitingSessions } from '../session-wait'
import { addressBeside, agentTitle, namedWithAddress } from '../session-title'
import { agentTabName, agentTabWords } from '../agent-name'
import { elsewhereTab, goTo } from '../tab-moves'
import { agentHasTab, endAgent, reopenAgentTab } from '../agent-actions'
import ConnectQuestion from './ConnectQuestion.vue'
import HandoverQuestion from './HandoverQuestion.vue'
import HostQuestion from './HostQuestion.vue'
import { decidePrograms, leftDisplays, leftKey, runningNames, type ProgramsAnswer } from '../agent-programs'
import { hostQuestionOf } from '../host-questions'
import { connectAsks, connectKey } from '../workspace-questions'
import { workspaceOf } from '../workspace-text'
import ApproveButton from './ui/ApproveButton.vue'
import CodeText from './ui/CodeText.vue'
import EmptyState from './ui/EmptyState.vue'
import CliMark from './ui/CliMark.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import PlainText from './ui/PlainText.vue'
import RowMenu, { type RowAction } from './ui/RowMenu.vue'
import SidePanel from './ui/SidePanel.vue'
import StatusBadge from './ui/StatusBadge.vue'

const { t, te } = useI18n()
const now = ref(performance.now())
const problem = ref<string | null>(null)
/** The session whose Disconnect waits for confirmation. */
// The active core's name over its lists, when things name their core.
const listCore = computed(() => coreTag(t, app.state?.active_core))
const confirming = ref<{ name: string; host: string; which: string; kind: SessionRow['kind']; tunnelled: boolean; core: string | null } | null>(null)
/** The session that is being handed to an agent, and the agent chosen. */
const handing = ref<SessionRow | null>(null)
const handTo = ref<string>('')
let timer: number | undefined

onMounted(() => {
  timer = window.setInterval(() => (now.value = performance.now()), 1000)
})
onBeforeUnmount(() => window.clearInterval(timer))

const clock = (ms: number) => timeOfDay(ms)
/** A DOM id of the row: kind and name, since the name alone may be shared. */
const rowId = (s: SessionRow) => `session-${s.kind}-${s.name}`

type Tone = 'success' | 'warning' | 'danger' | 'info' | 'neutral'
/** The badge of a row: who has control, by a word and an icon first. A tunnel of its own: its VNC session is being set up. */
function badge(c: SessionControl): { tone: Tone; icon: IconName } {
  if (c.why === 'tunnel') return { tone: 'info', icon: 'clock' }
  if (c.who === 'none') return { tone: 'neutral', icon: 'power' }
  if (c.who === 'agent') return { tone: 'info', icon: 'agent' }
  if (c.who === 'free') return { tone: 'neutral', icon: 'dot' }
  return c.pausedSince === null ? { tone: 'neutral', icon: 'user' } : { tone: 'warning', icon: 'keyboard' }
}
const SHELL_ICON = { READY: 'check', BUSY: 'clock', NO_SHELL_PROGRAM: 'list', NO_SHELL_PROMPT: 'terminal', NO_SHELL_UNCLEAR: 'question', BLOCKED: 'ban', CONNECTING: 'refresh' } satisfies Record<ShellState, IconName>

/** The commands of the desktop sessions, per kind. */
const DESKTOP = {
  rdp: { pause: api.rdpSessionPause, resume: api.rdpSessionResume, takeover: api.rdpSessionTakeover, disconnect: api.rdpSessionDisconnect },
  vnc: { pause: api.vncSessionPause, resume: api.vncSessionResume, takeover: api.vncSessionTakeover, disconnect: api.vncSessionDisconnect },
  web: { pause: api.webSessionPause, resume: api.webSessionResume, takeover: api.webSessionTakeover, disconnect: api.webSessionDisconnect },
} satisfies Record<ControlKind, unknown>
/** The same for the sessions that are a terminal. Handing over an SSH session answers with who had it; nothing is said of it, as
 *  for the other kinds. */
const TERMINALS = {
  ssh: { pause: api.sessionPause, resume: api.sessionResume, takeover: api.sessionTakeover, disconnect: api.sessionDisconnect },
  console: { pause: api.consoleSessionPause, resume: api.consoleSessionResume, takeover: api.consoleSessionTakeover, disconnect: api.consoleSessionDisconnect },
}
const isTerminal = (k: SessionRow['kind']): k is TerminalKind => k === 'ssh' || k === 'console'
const commandsOf = (k: SessionRow['kind']) => (isDesktopKind(k) ? DESKTOP[k] : TERMINALS[k === 'console' ? 'console' : 'ssh'])

/** Whether the panel must say that no browser is installed (the web sessions cannot start). */
const noBrowser = computed(() => services.webStatus?.browser.available === false)
watch(
  () => services.sessionsOpen,
  (open) => open && void readWebStatus(),
  { immediate: true },
)
const checking = ref(false)
async function checkBrowser(): Promise<void> {
  checking.value = true
  await readWebStatus()
  checking.value = false
}

/** A remote desktop (RDP or VNC), whose row shows the desktop's size. */
const isRemoteDesktop = (s: SessionRow) => s.kind === 'rdp' || s.kind === 'vnc'

/** The tunnel of a VNC or a web session, while it is open. */
const tunnelOf = (s: SessionRow) => services.sessions.find((x) => x.kind === 'tunnel' && x.name === s.name)

/** The path of the tunnel's local socket (Unix), or null for a TCP end (`127.0.0.1:<port>`, Windows). */
const socketOf = (e: TunnelEnds) => (e.local.startsWith('/') ? e.local : null)

/** The two ends of a tunnel in a sentence. */
const endsText = (e: TunnelEnds) =>
  e.kind && e.kind !== 'ssh'
    ? t('web.tunnel.endsCore', { local: e.local })
    : socketOf(e)
      ? t('vnc.tunnel.endsSocket', { remote: e.remote })
      : t('vnc.tunnel.ends', { local: e.local, remote: e.remote })
/** A tunnel row of its own as a web session's tunnel (the core's forwards, or an SSH forward named after a web session). */
const webTunnelRow = (s: SessionRow) => s.kind === 'tunnel' && Boolean(s.tunnel && (s.tunnel.session_opening || (s.tunnel.kind && s.tunnel.kind !== 'ssh') || /(^|-)web-/.test(s.name)))
/** A forward the core runs itself (kubectl, aws, gcloud, az): its own row can be stopped, also while it is being opened. */
const coreForward = (s: SessionRow) => s.kind === 'tunnel' && Boolean(s.tunnel?.kind && s.tunnel.kind !== 'ssh')
const opening = (s: SessionRow) => s.kind === 'tunnel' && s.state === 'CONNECTING'
/** The web session of a tunnel's row is still being opened, also once the tunnel itself is open (that of ssh is at once): its
 *  opening can be stopped, with the tunnel. */
const sessionOpening = (s: SessionRow) => opening(s) || (s.kind === 'tunnel' && s.tunnel?.session_opening === true)
/** What a tunnel row of its own reaches, in the shape of a web row's tunnel. */
const ownTunnel = (s: SessionRow): RowTunnel | null =>
  s.kind === 'tunnel' && s.tunnel?.kind && s.tunnel.kind !== 'ssh' ? { kind: s.tunnel.kind, through: s.target, remote: s.tunnel.remote } : null
/** The tunnel a web row runs through, from the row or from its tunnel row. */
const webTunnel = (s: SessionRow): RowTunnel | null => rowTunnel(s) ?? ownTunnel(s)

/** The restarts of the web sessions' tunnels, and since when the page knows of each. */
const restarts = ref<RestartsSeen>(new Map())
watch(
  () => services.sessions,
  (all) => noteRestarts(restarts.value, all.flatMap((s) => (s.kind === 'web' && s.web?.tunnel_state?.state === 'open' ? [{ key: sessionKey(s), state: s.web.tunnel_state }] : [])), performance.now(), Date.now()),
  { immediate: true },
)
/** What the row says of its tunnel's last restart, for a short time after it. */
function restartText(s: SessionRow): string | null {
  const [state, r] = [s.web?.tunnel_state, webTunnel(s)]
  return state?.state === 'open' && r && restartShown(restarts.value, sessionKey(s), now.value) ? tunnelRestartText(t, r.kind, state, clock(state.restarted_at_ms!)) : null
}
/** Why the tunnel of a session that is gone failed or ended, and what to do. */
function goneText(s: SessionRow): string | null {
  const [state, r] = [s.web?.tunnel_state, webTunnel(s)]
  return isKept(s) && state && r ? tunnelEndText(t, te, r, state) : null
}

/**
 * The rows in the order the window sends them, without the tunnels that belong to a VNC row (they are shown inside
 * it). A tunnel whose VNC session is not there yet keeps a row of its own.
 */
const rows = computed(() =>
  services.sessions
    .filter((s) => s.kind !== 'tunnel' || !services.sessions.some((x) => (x.kind === 'vnc' || x.kind === 'web') && x.name === s.name && (x.core ?? null) === (s.core ?? null)))
    .map((s) => ({ s, c: controlOf(s) })),
)

// ---- what waits comes first

const list = ref<HTMLElement | null>(null)
let pointerIn = false
/** The rows that stand in the group "Waiting for you"; it follows what waits, but not under the person's hands. */
const placed = ref(new Set(waitingSessions().map(sessionKey)))
const loose = computed(() => looseQuestions())
const left = computed(() => leftDisplays())
const waitingCount = computed(() => waitingKeys().length)
const groups = computed(() => {
  const first = rows.value.filter(({ s }) => placed.value.has(sessionKey(s)))
  const rest = rows.value.filter(({ s }) => !placed.value.has(sessionKey(s)))
  return [
    { id: 'waiting' as const, rows: first, shown: first.length > 0 || loose.value.length > 0 || connectAsks.questions.length > 0 || left.value.length > 0 },
    { id: 'other' as const, rows: rest, shown: rest.length > 0 },
  ].filter((g) => g.shown)
})
const grouped = computed(() => groups.value[0]?.id === 'waiting')
/** How many of those that wait still stand among the others. */
const furtherDown = computed(() => waitingSessions().filter((s) => !placed.value.has(sessionKey(s))).length)

function place(): void {
  const next = waitingSessions().map(sessionKey)
  if (next.length !== placed.value.size || next.some((k) => !placed.value.has(k))) placed.value = new Set(next)
}
const inHand = () => services.sessionsOpen && ((pointerIn && list.value !== null) || confirming.value !== null || handing.value !== null || endingOf.value !== null || ending.value !== null || Boolean(list.value?.contains(document.activeElement)))
/** Asked again after the focus has arrived where it goes: between two buttons of the list nothing has it. */
const placeWhenLeft = () => requestAnimationFrame(() => !inHand() && place())
function onPointer(inside: boolean): void {
  pointerIn = inside
  if (!inside) placeWhenLeft()
}
watch(
  () => services.sessionsOpen,
  (open) => {
    pointerIn = false
    if (open) place()
  },
)
watch(
  () => waitingKeys(),
  (now, before) => {
    if (!inHand()) place()
    // An agent's question has a notification that is read out; the others are said here.
    const fresh = waitingSessions().find((s) => now.includes(sessionKey(s)) && !before.includes(sessionKey(s)) && !questionFor(s.kind, s.name, s.core))
    if (fresh) announce(t('sessions.wait.announce', { host: fresh.host || fresh.name }))
    const stayed = leftDisplays().find((v) => now.includes(leftKey(v)) && !before.includes(leftKey(v)))
    if (stayed) announce(t('programs.announce', { agent: t(`agent.cli.${stayed.left!.cli}`), programs: runningNames(t, stayed.running ?? []) }))
  },
)

/** What the person is asked for, and by whom; an agent's question for the session says it itself (HandoverQuestion.vue). */
function needText(s: SessionRow, c: SessionControl): string | null {
  if (isKept(s)) return null
  const asked = s.kind === 'web' ? askedInPage(s.name, s.core ?? null) : undefined
  if (asked) return c.agent ? t('sessions.wait.asked', { agent: holderText(s, c.agent), message: asked.message ?? '' }) : t('web.row.asked', { message: asked.message ?? '' })
  if (c.why === 'pausedByAgent') return c.agent ? t('sessions.wait.left', { agent: holderText(s, c.agent) }) : t('sessions.wait.leftUnknown')
  return null
}

// ---- what is looked up: the row's closed part
const unfolded = ref(new Set<string>())
function onUnfold(s: SessionRow, e: Event): void {
  if ((e.target as HTMLDetailsElement).open) unfolded.value.add(sessionKey(s))
  else unfolded.value.delete(sessionKey(s))
}
/** The tunnel a row describes: its own, or the one its VNC session runs through. */
const tunnelShown = (s: SessionRow) => (s.kind === 'tunnel' ? (s.tunnel ? s : undefined) : (s.kind === 'vnc' || s.kind === 'web') && tunnelOf(s)?.tunnel ? tunnelOf(s) : undefined)
/** The closed part's name says what is in it. */
function detailsText(s: SessionRow): string {
  if (isKept(s)) return t('sessions.details.webGone')
  if (s.kind === 'web') return t(tunnelShown(s) ? 'sessions.details.webTunnel' : 'sessions.details.web')
  if (s.kind === 'tunnel') return t(opening(s) ? 'sessions.details.tunnelOpening' : 'sessions.details.tunnel')
  if (s.console?.interface === 'serial') return t('console.details.serial')
  if (isRemoteDesktop(s)) return t(tunnelShown(s) ? 'sessions.details.desktopTunnel' : 'sessions.details.desktop')
  return t(s.jobs.length ? 'sessions.details.sshJobs' : s.last_command ? 'sessions.details.sshLast' : 'sessions.details.ssh')
}

/** The row's menu: Disconnect last and apart, because it ends something; it asks first. */
const rowActions = (s: SessionRow, c: SessionControl): RowAction[] => [
  ...(delegated(s) ? [{ label: t('sessions.takeBack'), icon: 'arrowLeft', testid: 'session-take-back', run: () => void takeBack(s) } as RowAction] : []),
  { label: t('sessions.audit'), icon: 'list', testid: 'session-audit', run: () => showAudit({ session: s.name }) },
  ...(canStart(s.powershell) && !runs(s.powershell) && c.who !== 'none' ? [{ label: t('powershell.startOpen'), icon: 'play', testid: 'session-powershell-start', dialog: true, run: () => showPowerShell(s, true) } as RowAction] : []),
  ...((isDesktopKind(s.kind) || isTerminal(s.kind)) && c.who !== 'none' && canHand(s) ? [{ label: t('rdp.takeover.entry'), icon: 'agent', testid: 'session-takeover', dialog: true, run: () => startHanding(s) } as RowAction] : []),
  ...endAction(s),
]
/** How the row's session is ended. Stopping a web session that is still being opened ends nothing anyone works in, so it does not
 *  ask (P17); a kept row has its Dismiss as a button. */
function endAction(s: SessionRow): RowAction[] {
  if (isKept(s)) return []
  if (sessionOpening(s)) return [{ label: t('web.tunnel.stop'), icon: 'power', testid: 'session-stop-opening', apart: true, run: () => void letGo(s) }]
  if (s.kind === 'tunnel' && !coreForward(s)) return []
  return [{ label: t('sessions.disconnect'), icon: 'power', testid: 'session-disconnect', dialog: true, apart: true, run: () => askDisconnect(s) }]
}

/** A web session whose browser runs on this computer. */
const localBrowser = (s: SessionRow) => s.kind === 'web' && s.web?.placement === 'local'
/** The link to the row's core is down and being linked again: a local browser's page is out of the agents' reach. */
const rowLinkDown = (s: SessionRow) => ((s.core ?? null) === (app.state?.active_core ?? null) ? linkDown() : coreLinkDown(s.core))
const KIND_ICON: Record<SessionRow['kind'], IconName> = { ssh: 'terminal', rdp: 'monitor', vnc: 'monitor', web: 'globe', tunnel: 'tunnel', console: 'terminal' }

/** What the VNC server asked for, in words; an unknown value is shown as the server named it. */
function securityText(s: SessionRow): string {
  const v = s.vnc?.security ?? ''
  const key = v === 'None' ? 'none' : v === 'VNC authentication' ? 'vnc' : v === 'Apple Remote Desktop' ? 'apple' : null
  return key ? t(`vnc.security.${key}`) : t('vnc.security.other', { security: v })
}

/** The badge's words: the row's one statement about control. */
function controlText(s: SessionRow, c: SessionControl): string {
  if (opening(s)) return t('web.tunnel.opening')
  if (c.why === 'tunnel') return t(webTunnelRow(s) ? 'web.tunnel.waiting' : 'vnc.tunnel.waiting')
  if (c.why === 'ended') return t(isKept(s) && s.web?.tunnel_state?.state === 'failed' ? 'web.tunnel.notOpened' : 'sessions.control.ended')
  if (c.who === 'agent') return t('sessions.control.agent', { agent: holderText(s, c.agent) })
  return t(`sessions.control.${c.who}`)
}

/** Whose session it is, under the badge, for the person's own sessions; a paused agent is named here, too. */
function personText(s: SessionRow, c: SessionControl): string {
  if (c.why === 'ended') return ''
  if (c.why === 'own') return t('sessions.control.own')
  const agent = holderText(s, c.agent)
  if (c.why === 'requested') return t('sessions.control.requested', { agent })
  return c.who === 'agent' ? t('sessions.control.handedOver') : t('sessions.control.handedTo', { agent })
}

/** The systems of the session's host: one, several (a host may be in several systems), or none. */
function systemText(s: SessionRow): string {
  if (!s.systems.length) return t('sessions.systemNone')
  return s.systems.length === 1 ? t('sessions.system', { system: s.systems[0] }) : t('sessions.systems', { systems: s.systems.join(', ') })
}

/** The name of an agent to hand a session to, with its short id: the agent chooses the title of its tab. */
const agentName = (a: AgentView) => askerWords(t, { kind: 'agent', id: a.conversation, cli: a.cli, terminal: a.terminal, workspace: a.workspace }, a.core)

/** The conversation that has or waits for a session, by the name the bar over the session gives it. */
const holderText = (s: SessionRow, h: SessionHolder | null) =>
  h && !isPerson(s) && h.kind !== 'agent' ? t(`sessions.holder.${h.kind}`, { id: h.id }) : holderWords(t, h, s.core)

function leaseLeft(s: SessionRow): string {
  const ms = Math.max(0, (s.lease_left_secs ?? 0) * 1000 - (now.value - services.sessionsReceived))
  return formatTime(ms)
}

function lastResult(s: SessionRow): string {
  const l = s.last_command
  if (!l) return ''
  return l.state === 'ok' || l.state === 'failed' ? t(`sessions.last.${l.state}`, { code: l.exit_code ?? 0 }) : t(`sessions.last.${l.state}`)
}

async function act(fn: () => Promise<unknown>): Promise<boolean> {
  problem.value = null
  try {
    await fn()
    return true
  } catch (e) {
    problem.value = errorText(t, te, asApiError(e))
    return false
  }
}

function watchSession(s: SessionRow): void {
  // Its tab may be in another window: that one comes forward.
  const away = s.kind === 'tunnel' ? undefined : elsewhereTab(s.core, { kind: s.kind, session: s.name })
  if (away) return void goTo(away)
  if (isPerson(s) && isTerminal(s.kind)) {
    const open = personTabOf(s.kind, s.name, s.core ?? null)
    if (open) activate(open.key)
    else openPersonView(s.name, s.host, s.core ?? null, s.kind)
    return
  }
  if (isDesktopKind(s.kind)) openDesktopTab(s.name, s.kind, s.core ?? null)
  else openSessionTab(s.name, isTerminal(s.kind) ? s.kind : 'ssh')
}

/** The session's PowerShell in its tab, in the window that has it. */
function showPowerShell(s: SessionRow, start = false): void {
  const away = elsewhereTab(s.core, { kind: 'rdp', session: s.name })
  if (away) void goTo(away, start ? 'start' : 'show')
  else openPowerShell(s.name, s.core ?? null, start)
}

const takeBack = (s: SessionRow) => act(() => personApi.takeBack(s.kind as PersonKind, s.name, s.core ?? null))

/** The audit view is wide; the panel would narrow it, so it makes room. */
function showAudit(filter: { session?: string; conversation?: string }): void {
  closeSide()
  showView('audit', filter)
}

/** Where a display session is shown now, in words, with its icon. */
function placeOf(v: DisplayView): { icon: IconName; text: string; place: string } {
  // The window remembers the tab place until the session moves; a tab closed since then no longer shows it.
  const p = displayPlaceOf(v.name, v.core ?? null)?.place
  if (p === 'tab' && displayTab(v.name, v.core ?? null)) return { icon: 'inTab', text: t('display.row.inTab'), place: 'tab' }
  if (p === 'window') return { icon: 'appWindow', text: t('display.row.inWindow'), place: 'window' }
  return { icon: 'dot', text: t('display.row.notShown'), place: 'none' }
}

const displayCards = computed(() => services.displays.filter((v) => hasPrograms(v) && !(v.left && !v.left.kept)))

/** The display whose programs are being closed; and the kept one whose end is asked about first. */
const deciding = ref<string | null>(null)
const endingOf = ref<DisplayView | null>(null)
async function decide(v: DisplayView, decision: ProgramsAnswer): Promise<void> {
  if (deciding.value) return
  deciding.value = decision === 'end' ? v.name : ''
  problem.value = null
  try {
    const done = await decidePrograms(v, decision)
    announce(t(done.decision === 'keep' ? 'programs.kept' : 'programs.ended', { n: done.programs }))
  } catch (e) {
    const err = asApiError(e)
    // They ended by themselves meanwhile: the card goes with the next list.
    if (!(err.code === 'session_failed' && err.data?.kind === 'no_session')) problem.value = errorText(t, te, err)
  } finally {
    deciding.value = null
  }
  decided = v.name
  void keepKeyboard()
}
/** The card that was answered goes with its buttons, or stands among the others, when the next list comes: the keyboard
 *  then goes to the card, or to the panel's first button, unless the person has moved on. */
let decided: string | null = null
async function keepKeyboard(): Promise<void> {
  await nextTick()
  if (decided === null || (document.activeElement && document.activeElement !== document.body)) return
  const card = [...document.querySelectorAll<HTMLElement>('[data-testid=display-row]')].find((r) => r.dataset.name === decided)
  decided = null
  ;(card?.querySelector<HTMLElement>('button') ?? document.querySelector<HTMLElement>('[data-testid=sessions-close]'))?.focus()
}
watch(() => services.displays, () => void keepKeyboard())
function endKept(): void {
  const v = endingOf.value
  endingOf.value = null
  if (v) void decide(v, 'end')
}

const agentTabOf = (a: AgentView) => startedTabOf(a.terminal, a.core ?? null)

// An agent that runs in its core without a tab (the window was closed and opened again, job-48yx): Show opens a tab on
// it again, End ends it there. End cannot be undone and stands in a list, so it asks first, with Cancel focused (P17);
// when programs the agent started still run, the programs question follows (AgentProgramsDialog.vue).
const ending = ref<AgentView | null>(null)
/** Why Show or End of an agent failed, said in its own row (the panel's message stands far above the agents). */
const agentFailure = ref<{ key: string; text: string } | null>(null)
const failureOf = (a: AgentView) => (agentFailure.value?.key === itemKey(a.core, a.terminal) ? agentFailure.value.text : null)
function agentProblem(a: AgentView, code: string, error: { code: string; data?: unknown } | null): void {
  agentFailure.value = { key: itemKey(a.core, a.terminal), text: errorText(t, te, asApiError(error ? { ...error, code } : { code })) }
}
async function showOrReopen(a: AgentView): Promise<void> {
  agentFailure.value = null
  const away = elsewhereTab(a.core, { terminal: a.terminal })
  if (away) return goTo(away)
  if (agentTabOf(a)) return showAgent(a)
  const r = await reopenAgentTab(a)
  if (!r.ok) agentProblem(a, r.code, r.error)
}
async function endConfirmed(): Promise<void> {
  const a = ending.value
  ending.value = null
  if (!a) return
  agentFailure.value = null
  const r = await endAgent(a)
  if (r.outcome === 'failed') agentProblem(a, r.code, r.error)
}
/** The agent in a sentence: its name with its CLI (agent-name.ts), "demo-site · Claude Code" without a tab. */
const agentRowWords = (a: AgentView) => {
  const tab = agentTabOf(a)
  return tab ? agentTabWords(t, tab) : agentTitle(t, a.cli, a.directory)
}
/** The agent's name, as its tab shows it (agent-name.ts); without a tab, after the folder it was started in. */
function agentRowName(a: AgentView): string {
  const tab = agentTabOf(a)
  return tab ? agentTabName(t, tab) : (elsewhereTab(a.core, { terminal: a.terminal })?.tab.name ?? agentTitle(t, a.cli, a.directory))
}
/** An agent's terminal, in whichever workspace its tab is; the keyboard goes there. */
function showAgent(a: AgentView): void {
  const tab = agentTabOf(a)
  if (!tab) return
  activate(tab.key)
  requestAnimationFrame(() => tab.session.focus())
}

const showDisplayRow = (v: DisplayView) => act(() => showDisplay(t, v))

/** Whether the control of a session can change hands: not once it ended, and not while the person holds their own. */
const canControl = (s: SessionRow, c: SessionControl) => c.who !== 'none' && (!isPerson(s) || delegated(s))
const pause = (s: SessionRow) => act(() => commandsOf(s.kind).pause(s.name, s.core))
const resume = (s: SessionRow) =>
  act(async () => {
    await commandsOf(s.kind).resume(s.name, s.core)
    // Giving control of a web session back answers the agent's request the user did in the page.
    if (s.kind === 'web') await finishAskedInPage(s.name, s.core ?? null)
  })

/** Which session a question is about, and who loses it: the row may be out of sight behind the dialog. */
function whichText(s: SessionRow): string {
  const c = controlOf(s)
  const agent = c.why === 'requested' ? null : c.agent
  const which = s.account ? t('sessions.confirm.which', { name: s.name, account: s.account }) : t('sessions.confirm.whichName', { name: s.name })
  return `${which} ${agent ? t('sessions.confirm.usedBy', { agent: holderText(s, agent) }) : t('sessions.confirm.unused')}`
}

function askDisconnect(s: SessionRow): void {
  confirming.value = { name: s.name, host: namedWithAddress(s.host || s.name, s, services.sessions), which: whichText(s), kind: s.kind, tunnelled: Boolean(s.vnc?.tunnelled), core: s.core ?? null }
}

/**
 * Stops the opening of a web session, or takes the row of a session that is gone away. The row then goes with its button, so the
 * keyboard goes to the row that takes its place, or to the panel's first button. When the row went by itself meanwhile,
 * what was asked for has happened.
 */
let goneAt: { key: string; index: number } | null = null
async function letGo(s: SessionRow): Promise<void> {
  await rowGoes(sessionKey(s), async () => {
    try {
      await api.webSessionDisconnect(s.name, s.core)
    } catch (e) {
      const err = asApiError(e)
      if (!(err.code === 'session_failed' && err.data?.kind === 'no_session')) throw e
    }
  })
}
/** Does what takes a row away, and keeps the keyboard in the panel when the row goes. */
async function rowGoes(key: string, what: () => Promise<unknown>): Promise<void> {
  goneAt = { key, index: groups.value.flatMap((g) => g.rows).findIndex((r) => sessionKey(r.s) === key) }
  if (await act(what)) void afterGone()
  else goneAt = null
}
async function afterGone(): Promise<void> {
  if (!goneAt || rows.value.some(({ s }) => sessionKey(s) === goneAt?.key)) return
  const { index } = goneAt
  goneAt = null
  await nextTick()
  if (document.activeElement && document.activeElement !== document.body) return
  const cards = [...document.querySelectorAll<HTMLElement>('[data-testid=session-row]')]
  const next = cards[Math.min(index, cards.length - 1)]
  ;(next?.querySelector<HTMLElement>('.session-actions button') ?? document.querySelector<HTMLElement>('[data-testid=sessions-close]'))?.focus()
}
watch(rows, () => void afterGone())

async function disconnect(): Promise<void> {
  const c = confirming.value
  confirming.value = null
  if (c) await rowGoes(sessionKey({ ...c, core: c.core ?? undefined }), () => (c.kind === 'tunnel' ? api.webSessionDisconnect(c.name, c.core) : commandsOf(c.kind).disconnect(c.name, c.core)))
}

/** What ending the session ends, by kind. */
function confirmText(c: { kind: SessionRow['kind']; tunnelled: boolean }): string {
  if (c.kind === 'rdp') return t('rdp.confirm.text')
  if (c.kind === 'vnc') return c.tunnelled ? t('vnc.confirm.textTunnel') : t('vnc.confirm.text')
  if (c.kind === 'web' || c.kind === 'tunnel') return t('web.confirm.text')
  if (c.kind === 'console') return t('console.confirm')
  return t('sessions.confirm.text')
}

// ---- handing a session to an agent (never the person's own: there the agent asks and the person answers)

/** The agents the session can be handed to: every running agent of the window except the one that holds it. */
const candidates = computed<AgentView[]>(() => {
  const s = handing.value
  return services.agents.filter((a) => !a.ended && !(s?.holder?.kind === 'agent' && s.holder.terminal === a.terminal))
})
const canHand = (s: SessionRow) => !isPerson(s) && services.agents.some((a) => !a.ended && !(s.holder?.kind === 'agent' && s.holder.terminal === a.terminal))

function startHanding(s: SessionRow): void {
  handing.value = s
  handTo.value = candidates.value[0]?.conversation ?? ''
}

async function handOver(): Promise<void> {
  const s = handing.value
  const agent = services.agents.find((a) => a.conversation === handTo.value)
  handing.value = null
  if (!s || !agent) return
  const ok = await act(() => commandsOf(s.kind).takeover(s.name, agent.conversation, s.core))
  if (ok) announce(t('rdp.takeover.done', { name: s.name, agent: agentName(agent) }))
}
</script>

<template>
  <SidePanel
    id="sessions-panel"
    :open="services.sessionsOpen"
    :title="t('sessions.title')"
    testid="sessions-panel"
    close-testid="sessions-close"
    :close-label="t('sessions.close')"
    :close-tip="withKeys(t('sessions.close'), 'sessions')"
    @close="closeSide()"
  >
    <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="sessions-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
    <!-- No browser: the agents cannot open web pages; what to install, and a check after installing. -->
    <section v-if="noBrowser" class="message web-no-browser" data-tone="warning" data-testid="web-no-browser" aria-labelledby="web-no-browser-title">
      <Icon name="globe" />
      <div class="web-no-browser-text">
        <p id="web-no-browser-title" class="web-no-browser-title">{{ t('web.status.title') }}</p>
        <p>{{ t('web.status.text') }}</p>
        <p v-if="services.webStatus?.browser.detail" class="muted web-no-browser-detail" data-testid="web-no-browser-detail"><PlainText :text="services.webStatus.browser.detail" /></p>
        <button type="button" class="btn btn-sm" data-testid="web-status-check" :disabled="checking" @click="checkBrowser()"><Icon name="refresh" />{{ t('web.status.check') }}</button>
      </div>
    </section>
    <!-- The sessions and agents are the active core's: one line names it, when things name their core (cores.ts
         `coreTag`), instead of the same name on every row. -->
    <p v-if="listCore" class="panel-core" data-testid="sessions-core" :data-core="app.state?.active_core"><Icon name="server" /><span>{{ t('cores.tag.line', { core: listCore }) }}</span></p>
    <EmptyState v-if="!rows.length && !displayCards.length && !left.length" icon="sessions" testid="sessions-none">
      {{ t('sessions.none') }}
      <template #action>
        <button type="button" class="btn" aria-haspopup="dialog" data-testid="sessions-connect" @click="connectUi.picker = true"><Icon name="plug" />{{ t('shell.connect') }}</button>
      </template>
    </EmptyState>
    <div v-if="groups.length" ref="list" class="session-list" @pointerenter="onPointer(true)" @pointerleave="onPointer(false)" @focusout="placeWhenLeft">
    <section v-for="g in groups" :key="g.id" class="session-group" :aria-labelledby="grouped ? `sessions-group-${g.id}` : undefined" :data-testid="`sessions-${g.id}`">
    <h3 v-if="grouped" :id="`sessions-group-${g.id}`" class="panel-section-title" :class="{ 'session-group-waiting': g.id === 'waiting' }" tabindex="-1" :data-autofocus="g.id === 'waiting' || undefined" :data-testid="`sessions-${g.id}-title`">
      <Icon v-if="g.id === 'waiting'" name="message" />
      <span>{{ g.id === 'waiting' ? t('sessions.wait.title', { n: waitingCount }) : t('sessions.wait.others', { n: g.rows.length }) }}</span>
      <span v-if="g.id === 'waiting' && furtherDown" class="session-group-more" data-testid="sessions-further-down">{{ t('sessions.wait.furtherDown', { n: furtherDown }) }}</span>
    </h3>
    <!-- A question for a session that has no row here (of another core): the card says which session and which core. -->
    <template v-if="g.id === 'waiting'">
      <article v-for="q in loose" :key="`loose:${questionKey(q)}`" class="entry session" data-testid="session-question">
        <HandoverQuestion :q="q" place="panel" />
      </article>
      <article v-for="q in connectAsks.questions" :key="`connect:${connectKey(q)}`" class="entry session" data-testid="session-connect-ask">
        <ConnectQuestion :q="q" place="panel" />
      </article>
      <!-- An agent has ended and programs it started still run: the same two answers as before closing its tab. -->
      <article v-for="v in left" :key="leftKey(v)" class="entry session" data-testid="display-left" :data-name="v.name" :aria-labelledby="`left-${v.name}-label`">
        <div class="entry-line">
          <Icon name="appWindow" class="session-kind" />
          <h4 :id="`left-${v.name}-label`" class="session-host">{{ displayLabel(t, v) }}</h4>
        </div>
        <p>{{ t('programs.left', { agent: t('audit.who.agent', { cli: t(`agent.cli.${v.left!.cli}`), id: v.left!.conversation.slice(0, 8) }), time: clock(v.left!.ended_ms) }) }}</p>
        <div class="actions">
          <button type="button" class="btn btn-sm" data-testid="display-left-show" @click="showDisplayRow(v)"><Icon name="appWindow" />{{ t('sessions.show') }}</button>
          <button type="button" class="btn btn-sm" :aria-disabled="deciding !== null" data-testid="display-left-keep" @click="decide(v, 'keep')">{{ t('programs.keep') }}</button>
          <button type="button" class="btn btn-sm" :aria-disabled="deciding !== null" data-testid="display-left-end" @click="decide(v, 'end')">{{ deciding === v.name ? t('programs.ending') : t('programs.end') }}</button>
        </div>
      </article>
    </template>
    <article
      v-for="{ s, c } in g.rows"
      :key="sessionKey(s)"
      class="entry session"
      :class="{ paused: c.pausedSince !== null }"
      data-testid="session-row"
      :data-core="s.core"
      :data-name="s.name"
      :data-kind="s.kind"
      :aria-labelledby="`${rowId(s)}-host ${rowId(s)}-address ${rowId(s)}-kind`"
    >
      <div class="entry-line">
        <Icon :name="KIND_ICON[s.kind]" class="session-kind" />
        <h4 :id="`${rowId(s)}-host`" class="session-host" data-testid="session-host">{{ s.host }}</h4>
        <span v-if="addressBeside(s, services.sessions)" :id="`${rowId(s)}-address`" class="session-address" data-testid="session-address">{{ addressBeside(s, services.sessions) }}</span>
        <span :id="`${rowId(s)}-kind`" class="visually-hidden">{{ coreForward(s) ? t('web.tunnel.title') : t(`sessions.kind.${s.kind}`) }}</span>
      </div>
      <p class="meta session-id">
        <span class="mono" data-testid="session-name">{{ s.name }}</span>
        <span v-if="s.console" data-testid="session-interface" :data-interface="s.console.interface">{{ protocolName(t, s.console.interface) }}</span>
        <span v-if="s.account" data-testid="session-account">{{ t('sessions.account', { account: s.account }) }}</span>
      </p>
      <HandoverQuestion v-if="questionFor(s.kind, s.name, s.core)" :key="`q:${s.core}:${s.kind}:${s.name}`" :q="questionFor(s.kind, s.name, s.core)!" place="panel" />
      <HostQuestion v-if="hostQuestionOf(s.kind, s.name, s.core)" :key="`h:${s.core}:${s.kind}:${s.name}`" :q="hostQuestionOf(s.kind, s.name, s.core)!" place="panel" />
      <p v-if="needText(s, c)" class="message" data-tone="info" :data-testid="s.kind === 'web' && askedInPage(s.name, s.core ?? null) ? 'session-asked' : 'session-need'"><Icon name="message" /><span>{{ needText(s, c) }}</span></p>
      <!-- A web session's page: its title (a session that is gone may have had none), where its browser runs when that is this computer, a dialog that waits. -->
      <template v-if="s.kind === 'web' && s.web">
        <p v-if="s.web.title || !isKept(s)" class="session-page-title" data-testid="session-page-title">{{ s.web.title || t('web.tabs.untitled') }}</p>
        <p v-if="webTunnel(s)" class="session-note session-through" data-testid="session-through" :data-kind="webTunnel(s)!.kind" :data-state="s.state === 'ENDED' ? 'closed' : 'open'">
          <Icon name="tunnel" /><span>{{ tunnelLine(t, webTunnel(s)!) }}{{ s.state === 'ENDED' && !isKept(s) ? `. ${t('web.tunnel.closed')}` : '' }}</span>
        </p>
        <p v-if="restartText(s)" class="session-note" data-testid="session-tunnel-restarted"><Icon name="refresh" /><span>{{ restartText(s) }}</span></p>
        <p v-if="goneText(s)" class="message" data-tone="warning" data-testid="session-tunnel-gone" :data-reason="s.web.tunnel_state?.reason" :data-cause="s.web.tunnel_state?.cause">
          <Icon name="alert" /><span>{{ goneText(s) }}</span>
        </p>
        <p v-if="localBrowser(s) && !isKept(s)" class="session-note session-placement" data-testid="session-placement" data-placement="local">
          <Icon name="monitor" /><span>{{ t('web.local.row') }}</span>
        </p>
        <p v-if="localBrowser(s) && s.state !== 'ENDED' && rowLinkDown(s)" class="message" data-tone="warning" data-testid="session-detached">
          <Icon name="alert" /><span>{{ t('web.local.detached') }}</span>
        </p>
        <p v-if="s.web.dialog && !isKept(s)" class="message" data-tone="warning" data-testid="session-dialog" :data-kind="s.web.dialog.kind">
          <Icon name="message" /><span>{{ s.web.dialog.message ? t('web.row.dialog', { message: s.web.dialog.message }) : t('web.row.dialogEmpty') }}</span>
        </p>
      </template>
      <!-- A web session's tunnel that is there before its session: what it reaches, while it or the page is being opened. -->
      <p v-if="ownTunnel(s)" class="session-note session-through" data-testid="session-through" :data-kind="ownTunnel(s)!.kind" data-state="opening">
        <Icon name="tunnel" /><span>{{ tunnelLine(t, ownTunnel(s)!) }}</span>
      </p>
      <!-- A VNC session without protection: said in words, with an icon, the stronger warning first. -->
      <template v-if="s.kind === 'vnc' && s.vnc">
        <p v-if="s.vnc.security === 'None'" class="message" data-tone="danger" data-testid="session-warning" data-warning="no_password">
          <Icon name="alert" /><span>{{ t('vnc.row.noPassword', { target: s.target }) }}</span>
        </p>
        <p v-if="!s.vnc.tunnelled" class="message" data-tone="warning" data-testid="session-warning" data-warning="unencrypted">
          <Icon name="alert" /><span>{{ t('vnc.row.unencrypted') }}</span>
        </p>
      </template>
      <p v-if="s.console && !s.console.encrypted && s.state !== 'ENDED'" class="message" data-tone="warning" data-testid="session-warning" data-warning="unencrypted">
        <Icon name="alert" /><span>{{ t('console.unencrypted.row') }}</span>
      </p>
      <!-- Who has control: one statement, the badge; beside it the shell's state and the number of its background jobs,
           under it why. What an agent left to the person is said at the top of the row. -->
      <div
        class="session-control"
        :data-testid="s.kind === 'tunnel' ? undefined : isPerson(s) ? 'session-person' : 'session-holder'"
        :data-state="isPerson(s) ? personState(s) : undefined"
        :data-kind="isPerson(s) || s.kind === 'tunnel' ? undefined : (s.holder?.kind ?? 'free')"
        :data-id="isPerson(s) || s.kind === 'tunnel' ? undefined : (s.holder?.id ?? '')"
        :data-control="c.who"
      >
        <p class="entry-line">
          <StatusBadge :tone="badge(c).tone" :icon="badge(c).icon" data-testid="session-state" :data-state="s.state">{{ controlText(s, c) }}</StatusBadge>
          <span v-if="shellOf(s)" class="session-shell" data-testid="session-shell" :data-state="shellOf(s)"><Icon :name="SHELL_ICON[shellOf(s)!]" />{{ t(`sessions.state.${shellOf(s)}`) }}</span>
          <span v-if="s.jobs.length" class="session-shell" data-testid="session-jobs-count">{{ t('sessions.jobsCount', { n: s.jobs.length }) }}</span>
        </p>
        <p v-if="c.pausedSince !== null || (isPerson(s) && personText(s, c))" class="session-why">
          <span v-if="c.pausedSince !== null" data-testid="session-paused">{{ c.why === 'pausedByAgent' ? t('sessions.control.leftByAgent') : t('sessions.paused') }}</span>
          <span v-if="c.pausedSince !== null" class="muted">{{ t('sessions.control.since', { time: clock(c.pausedSince) }) }}</span>
          <span v-if="isPerson(s) && personText(s, c)">{{ personText(s, c) }}</span>
          <span v-else-if="c.who === 'you' && c.agent && c.why !== 'pausedByAgent'">{{ t('sessions.control.waiting', { agent: holderText(s, c.agent) }) }}</span>
        </p>
      </div>
      <!-- An RDP session's PowerShell: how it stands, and the way to its commands. Absent from a core without it. -->
      <div v-if="s.powershell && c.who !== 'none'" class="session-note session-powershell" data-testid="session-powershell" :data-state="s.powershell.state">
        <Icon :name="stateIcon(s.powershell)" />
        <p>
          <button type="button" class="btn-link" :aria-label="t('powershell.rowOpen', { name: s.name })" data-testid="session-powershell-open" @click="showPowerShell(s)">PowerShell</button><span>: <PlainText :text="stateWords(t, s.powershell, s.core)" /></span>
          <code v-if="s.powershell.busy?.command" class="session-powershell-command" data-testid="session-powershell-command"><PlainText :text="s.powershell.busy.command" /></code>
        </p>
      </div>
      <p v-if="s.person?.host_differs" class="session-note" data-testid="session-host-differs"><Icon name="alert" /><span>{{ t('person.hostDiffers') }}</span></p>
      <p v-else-if="s.person?.host_key === 'unverified'" class="session-note" data-testid="session-host-unverified"><Icon name="fingerprint" /><span>{{ t('person.hostUnverified') }}</span></p>
      <!-- What is looked up, not watched: closed, named after what is in it, and as the person left it when the row moves. -->
      <details class="session-details" data-testid="session-details" :open="unfolded.has(sessionKey(s))" @toggle="onUnfold(s, $event)">
        <summary>{{ detailsText(s) }}</summary>
        <div class="session-details-body">
          <p class="meta" data-testid="session-where">
            <!-- A web row shows its origin in the page address below. -->
            <span v-if="s.kind !== 'web'" class="mono" data-testid="session-target">{{ s.target }}</span>
            <span v-if="s.console?.line" data-testid="session-line">{{ s.console.line }}</span>
            <span v-if="s.console?.device && s.console.device !== s.target" data-testid="session-device">{{ t('console.device', { device: s.console.device }) }}</span>
            <span v-if="s.kind !== 'tunnel' && s.kind !== 'web'" data-testid="session-system" :data-assigned="s.system_assigned" :data-count="s.systems.length">{{ systemText(s) }}</span>
            <span v-if="s.workspaces?.length" data-testid="session-workspaces">{{ t('workspaces.inline', { names: s.workspaces.map((w) => workspaceOf(t, w)).join(', ') }) }}</span>
            <span v-if="isRemoteDesktop(s)" data-testid="session-desktop-size">{{
              s.desktop ? t('rdp.row.desktop', { width: s.desktop.width, height: s.desktop.height }) : t(`sessions.kind.${s.kind}`)
            }}</span>
            <span v-if="s.kind === 'vnc'" data-testid="session-security" :data-security="s.vnc?.security ?? ''">{{ securityText(s) }}</span>
          </p>
          <template v-if="s.kind === 'web' && s.web">
            <p class="mono session-page-url" data-testid="session-page-url">{{ s.web.url || s.web.origin }}</p>
            <p class="meta">
              <span v-if="s.web.purpose" data-testid="session-purpose">{{ t('web.row.purpose', { purpose: s.web.purpose }) }}</span>
              <span v-if="!isKept(s)" data-testid="session-tabs" :data-count="s.web.tabs.length">{{ t('web.row.tabs', { n: s.web.tabs.length }) }}</span>
            </p>
          </template>
          <p v-if="s.kind === 'vnc' && s.vnc?.tunnelled" class="session-note session-protection" data-testid="session-protection">
            <Icon name="lock" /><span>{{ t('vnc.row.tunnelled', { via: s.vnc.via ?? tunnelOf(s)?.target ?? '' }) }}</span>
          </p>
          <!-- The SSH tunnel: inside its VNC row, or the row's own content while the VNC session is still being set up. -->
          <section v-if="tunnelShown(s)" class="session-tunnel-part" :data-testid="s.kind === 'vnc' || s.kind === 'web' ? 'session-tunnel' : undefined" :data-kind="tunnelShown(s)!.tunnel!.kind ?? 'ssh'" :aria-labelledby="`${rowId(s)}-tunnel`">
            <p :id="`${rowId(s)}-tunnel`" class="panel-section-title">{{ tunnelShown(s)!.tunnel!.kind && tunnelShown(s)!.tunnel!.kind !== 'ssh' ? t(`web.way.name.${tunnelShown(s)!.tunnel!.kind}`) : t('vnc.tunnel.title') }}</p>
            <div class="session-tunnel">
              <Icon name="tunnel" /><div class="session-tunnel-text">
                <span v-if="s.kind === 'vnc' || s.kind === 'web'" class="mono" data-testid="session-tunnel-target">{{ tunnelShown(s)!.target }}</span>
                <span v-if="tunnelShown(s)!.tunnel!.kind && tunnelShown(s)!.tunnel!.kind !== 'ssh'" class="mono" data-testid="session-tunnel-remote">{{ tunnelShown(s)!.tunnel!.remote }}</span>
                <!-- The local end is not known while the tunnel is being opened. -->
                <span v-if="tunnelShown(s)!.tunnel!.local" class="muted" data-testid="session-tunnel-ends" :data-local="socketOf(tunnelShown(s)!.tunnel!) ? 'socket' : 'tcp'">{{ endsText(tunnelShown(s)!.tunnel!) }}</span>
                <template v-if="socketOf(tunnelShown(s)!.tunnel!)">
                  <span class="muted">{{ t('vnc.tunnel.socketPath') }}</span>
                  <code class="session-socket-path" data-testid="session-tunnel-socket"><template v-for="(part, i) in pathParts(socketOf(tunnelShown(s)!.tunnel!)!)" :key="i">{{ part }}<wbr /></template></code>
                </template>
              </div>
            </div>
          </section>
          <p v-if="c.agent && c.why !== 'requested' && s.lease_left_secs !== null" class="meta" data-testid="session-lease">{{ t('sessions.leaseOf', { agent: holderText(s, c.agent), time: leaseLeft(s) }) }}</p>
          <section v-if="s.jobs.length" class="job-bar" data-testid="session-jobs">
            <p class="panel-section-title">{{ t('sessions.jobs') }}</p>
            <p v-for="j in s.jobs" :key="j.id" class="job" data-testid="session-job" :data-id="j.id">
              <code>{{ j.command }}</code>
              <span class="muted">{{ t('sessions.jobSince', { time: clock(j.started_ms) }) }}</span>
            </p>
          </section>
          <p v-if="s.last_command" class="last" data-testid="session-last" :data-state="s.last_command.state">
            <span class="muted">{{ t('sessions.last.title') }}</span>
            <code>{{ s.last_command.text }}</code>
            <span class="muted">{{ clock(s.last_command.at_ms) }} · {{ lastResult(s) }}</span>
          </p>
        </div>
      </details>
      <!-- Two actions: open it, change who has control. The others are in the row's menu, also the end of a hand-over: the
           control is what stops an agent at once, it can be undone, and its button stands here in every row. -->
      <div class="session-actions">
        <div class="actions">
        <button v-if="isKept(s)" type="button" class="btn btn-sm" data-testid="session-dismiss" @click="letGo(s)"><Icon name="x" />{{ t('sessions.dismiss') }}</button>
        <button v-else-if="s.kind !== 'tunnel'" type="button" class="btn btn-sm" :data-testid="isDesktopKind(s.kind) ? 'session-desktop' : isPerson(s) ? 'session-show' : 'session-watch'" @click="watchSession(s)">
          <Icon :name="KIND_ICON[s.kind]" />{{ t('sessions.show') }}
        </button>
        <!-- One button whose words change, so the keyboard stays on it when the control changes hands. -->
        <button v-if="s.kind !== 'tunnel' && canControl(s, c)" type="button" class="btn btn-sm" :class="{ 'btn-primary': s.paused }" :data-testid="s.paused ? 'session-resume' : 'session-pause'" @click="s.paused ? resume(s) : pause(s)">
          <Icon :name="s.paused ? 'play' : 'keyboard'" />{{ !s.paused ? t('sessions.control.take') : s.kind === 'web' && askedInPage(s.name, s.core ?? null) ? t('web.ask.done') : t('sessions.control.giveBack') }}
        </button>
        </div>
        <RowMenu :of="s.host" :actions="rowActions(s, c)" testid="session-menu" />
      </div>
    </article>
    </section>
    </div>

    <!-- The display sessions of the core: the desktops of programs with a graphical interface. -->
    <article
      v-for="v in displayCards"
      :key="itemKey(v.core, `display:${v.name}`)"
      class="entry session"
      data-testid="display-row"
      :data-core="v.core"
      :data-name="v.name"
      :data-state="v.state"
      :aria-labelledby="`display-row-${v.name}-label display-row-${v.name}-kind`"
    >
      <div class="entry-line">
        <Icon name="appWindow" class="session-kind" />
        <h4 :id="`display-row-${v.name}-label`" class="session-host" data-testid="display-row-label">{{ displayLabel(t, v) }}</h4>
        <span :id="`display-row-${v.name}-kind`" class="visually-hidden">{{ t('display.kind') }}</span>
        <span class="muted mono" data-testid="session-name">{{ v.name }}</span>
      </div>
      <p class="meta">
        <span>{{ t('display.kind') }}</span>
        <span v-if="v.left || programNames(v).length" data-testid="display-row-owner">{{ displayOwner(t, v) }}</span>
        <span data-testid="display-row-size">{{ t('rdp.row.desktop', { width: v.width, height: v.height }) }}</span>
        <span>{{ t('display.row.display', { display: v.display }) }}</span>
        <span v-if="v.programs.length" data-testid="display-row-programs">{{ t('display.row.programs', { n: v.programs.length }) }}</span>
        <span>{{ t('display.row.since', { time: clock(v.started_ms) }) }}</span>
      </p>
      <div class="entry-line">
        <StatusBadge :tone="v.state === 'active' ? 'success' : 'warning'" :icon="v.state === 'active' ? 'check' : 'alert'" data-testid="display-row-state" :data-state="v.state">{{
          t(`display.row.state.${v.state}`)
        }}</StatusBadge>
      </div>
      <p v-if="v.state === 'disconnected'" class="message" data-tone="warning" data-testid="display-row-disconnected"><Icon name="alert" /><span>{{ t('display.disconnected') }}</span></p>
      <p v-else-if="v.state === 'window_here'" class="message" data-tone="warning" data-testid="display-row-window-here"><Icon name="alert" /><span>{{ t('display.windowHere') }}</span></p>
      <p class="session-note" data-testid="display-row-place" :data-place="placeOf(v).place"><Icon :name="placeOf(v).icon" /><span>{{ placeOf(v).text }}</span></p>
      <div class="session-actions">
        <div class="actions">
          <button type="button" class="btn btn-sm" data-testid="display-show" @click="showDisplayRow(v)"><Icon name="appWindow" />{{ t('sessions.show') }}</button>
          <button v-if="v.left" type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="display-programs-end" @click="endingOf = v">{{ t('programs.end') }}</button>
        </div>
        <RowMenu v-if="v.owner === 'conversation' && v.conversation" :of="displayLabel(t, v)" :actions="[{ label: t('sessions.audit'), icon: 'list', testid: 'display-audit', run: () => showAudit({ conversation: v.conversation! }) }]" testid="display-menu" />
      </div>
    </article>

    <h3 class="panel-section-title">{{ t('sessions.agents') }}</h3>
    <p v-if="!services.agents.length" class="muted" data-testid="sessions-agents-none">{{ t('sessions.agentsNone') }}</p>
    <article v-for="a in services.agents" :key="itemKey(a.core, a.terminal)" class="entry agent-row" data-testid="sessions-agent" :data-core="a.core" :data-terminal="a.terminal" :data-ended="a.ended">
      <div class="entry-line">
        <CliMark :cli="a.cli" />
        <strong data-testid="sessions-agent-name">{{ agentRowName(a) }}</strong>
      </div>
      <!-- The whole path, wrapped: the bar above the agent's terminal shows it on one line and may cut it. -->
      <p class="agent-directory" data-testid="sessions-agent-directory" :data-directory="a.current_directory">
        <Icon name="folder" /><span class="visually-hidden">{{ t('agent.directoryLabel') }}</span><code><template v-for="(part, i) in pathParts(a.current_directory)" :key="i">{{ part }}<wbr /></template></code>
      </p>
      <p v-if="a.current_directory !== a.directory" class="meta agent-started" data-testid="sessions-agent-started">
        {{ t('agent.startedIn', { directory: a.directory }) }}
      </p>
      <!-- A badge names the state in a word or two (job-fsz): the sentences stay in the bar above the agent's terminal,
           but for why an agent is not guarded: that is said wherever the state is. -->
      <div class="entry-line">
        <StatusBadge v-if="a.ended" icon="power">{{ t('sessions.agentEnded') }}</StatusBadge>
        <StatusBadge v-else-if="a.guard === 'guarded'" tone="success" icon="shieldCheck">{{ t('agent.guard.guardedBadge') }}</StatusBadge>
        <StatusBadge v-else-if="a.guard === 'checking' && a.waiting_for_prompt" icon="message" data-testid="sessions-agent-waiting">{{ t('agent.guard.waitingBadge') }}</StatusBadge>
        <StatusBadge v-else-if="a.guard === 'checking'" icon="clock">{{ t('agent.guard.checkingBadge') }}</StatusBadge>
        <StatusBadge v-else tone="danger" icon="shieldOff">{{ t('agent.guard.notGuardedBadge') }}</StatusBadge>
      </div>
      <p v-if="!a.ended && a.guard === 'not_guarded' && notGuardedWhy(t, a)" class="meta" data-testid="sessions-agent-unguarded">{{ notGuardedWhy(t, a) }}</p>
      <!-- The launch's warnings in the user's language where the page knows them (launch-texts.ts), else as sent. -->
      <section v-if="a.launch_warnings.length" class="agent-warnings" :aria-labelledby="`agent-warnings-${a.terminal}`" data-testid="sessions-agent-warnings">
        <h4 :id="`agent-warnings-${a.terminal}`" class="agent-warnings-title"><Icon name="alert" />{{ t('agent.warnings.title') }}</h4>
        <ul>
          <li v-for="(w, i) in a.launch_warnings" :key="i" data-testid="sessions-agent-warning"><CodeText :parts="warningParts(t, w)" /></li>
        </ul>
      </section>
      <p v-if="!a.ended && !agentHasTab(a)" class="meta" data-testid="sessions-agent-no-tab">{{ t('sessions.agentNoTab') }}</p>
      <p v-if="a.used.length" class="meta">{{ t('sessions.agentUsed', { tools: a.used.join(', ') }) }}</p>
      <p v-if="failureOf(a)" class="message" data-tone="danger" role="alert" data-testid="sessions-agent-problem"><Icon name="alert" /><span>{{ failureOf(a) }}</span></p>
      <div class="actions">
        <button v-if="!a.ended || agentTabOf(a)" type="button" class="btn btn-sm" data-testid="agent-show" @click="showOrReopen(a)"><Icon name="terminal" />{{ t('sessions.show') }}</button>
        <button type="button" class="btn btn-sm" data-testid="agent-audit" @click="showAudit({ conversation: a.conversation })"><Icon name="list" />{{ t('sessions.audit') }}</button>
        <button v-if="!a.ended && !agentHasTab(a)" type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="agent-end" @click="ending = a"><Icon name="power" />{{ t('sessions.agentEnd') }}</button>
      </div>
    </article>

    <ModalDialog
      v-if="confirming"
      :key="`${confirming.kind}:${confirming.name}`"
      labelledby="disconnect-title"
      describedby="disconnect-which disconnect-text"
      @cancel="confirming = null"
      @dismissed="confirming = null"
    >
      <div class="modal-body" data-testid="confirm-disconnect" :data-kind="confirming.kind">
        <div class="modal-head">
          <Icon name="power" />
          <h2 id="disconnect-title">{{ t('sessions.confirm.title', { host: confirming.host }) }}</h2>
        </div>
        <p id="disconnect-which" data-testid="disconnect-which"><PlainText :text="confirming.which" /></p>
        <p id="disconnect-text">{{ confirmText(confirming) }}</p>
        <div class="actions">
          <button type="button" class="btn" autofocus data-testid="confirm-cancel" @click="confirming = null">{{ t('sessions.confirm.cancel') }}</button>
          <ApproveButton own class="btn btn-danger" data-testid="confirm-ok" @approve="disconnect()">{{ t('sessions.confirm.ok') }}</ApproveButton>
        </div>
      </div>
    </ModalDialog>

    <!-- Ending an agent without a tab: it cannot be undone, so it asks first; Cancel has the keyboard. -->
    <ModalDialog v-if="ending" :key="`end:${itemKey(ending.core, ending.terminal)}`" labelledby="agent-end-title" describedby="agent-end-text" @cancel="ending = null" @dismissed="ending = null">
      <div class="modal-body" data-testid="confirm-agent-end">
        <div class="modal-head">
          <Icon name="power" />
          <h2 id="agent-end-title"><PlainText :text="t('sessions.agentEndTitle', { agent: agentRowWords(ending) })" /></h2>
        </div>
        <p id="agent-end-text">{{ t('sessions.agentEndText') }}</p>
        <div class="actions">
          <button type="button" class="btn" autofocus data-testid="agent-end-cancel" @click="ending = null">{{ t('sessions.confirm.cancel') }}</button>
          <ApproveButton own class="btn btn-danger" data-testid="agent-end-ok" @approve="endConfirmed()">{{ t('sessions.agentEndOk') }}</ApproveButton>
        </div>
      </div>
    </ModalDialog>

    <!-- Programs the person kept: closing them may lose work, so it asks first, as Disconnect does. -->
    <ModalDialog v-if="endingOf" labelledby="programs-end-title" describedby="programs-end-text" @cancel="endingOf = null" @dismissed="endingOf = null">
      <div class="modal-body" data-testid="confirm-programs-end">
        <div class="modal-head">
          <Icon name="power" />
          <h2 id="programs-end-title">{{ t('programs.endTitle', { programs: runningNames(t, endingOf.running ?? []) }) }}</h2>
        </div>
        <p id="programs-end-text">{{ t('programs.endText') }}</p>
        <div class="actions">
          <button type="button" class="btn" autofocus @click="endingOf = null">{{ t('sessions.confirm.cancel') }}</button>
          <ApproveButton own class="btn btn-danger" data-testid="confirm-programs-ok" @approve="endKept()">{{ t('programs.end') }}</ApproveButton>
        </div>
      </div>
    </ModalDialog>

    <!-- Handing an RDP or VNC session to an agent: one native radio group in a form (the keyboard's way through a choice). -->
    <ModalDialog v-if="handing" :key="`hand:${handing.name}`" labelledby="takeover-title" describedby="takeover-text" @cancel="handing = null" @dismissed="handing = null">
      <form class="modal-body" data-testid="takeover-dialog" @submit.prevent="handOver()">
        <div class="modal-head">
          <Icon name="agent" />
          <h2 id="takeover-title">{{ t('rdp.takeover.title', { name: namedWithAddress(handing.name, handing, services.sessions) }) }}</h2>
        </div>
        <p id="takeover-text">{{ t('rdp.takeover.text') }}</p>
        <fieldset class="choice-list">
          <legend>{{ t('rdp.takeover.legend') }}</legend>
          <label v-for="(a, i) in candidates" :key="itemKey(a.core, a.terminal)" class="choice" data-testid="takeover-agent" :data-conversation="a.conversation">
            <input v-model="handTo" type="radio" name="takeover-agent" :value="a.conversation" :autofocus="i === 0" />
            <CliMark :cli="a.cli" />
            <span class="choice-text">
              <span><PlainText :text="agentName(a)" /></span>
              <span class="muted choice-detail">{{ a.current_directory }}</span>
            </span>
          </label>
        </fieldset>
        <div class="actions">
          <button type="button" class="btn" data-testid="takeover-cancel" @click="handing = null">{{ t('sessions.confirm.cancel') }}</button>
          <ApproveButton own type="submit" class="btn btn-primary" data-testid="takeover-ok" :disabled="!handTo">{{ t('rdp.takeover.ok') }}</ApproveButton>
        </div>
      </form>
    </ModalDialog>
  </SidePanel>
</template>
