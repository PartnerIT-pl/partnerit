// What the application's services show in the page: the open questions of `ssh` and `su` (the password window), the
// questions of RDP connections (`rdp-prompts`: a certificate, a password), the password questions of VNC connections
// (`vnc-prompts`) and the
// commands held for the user's approval (the approval panel), and the agent launches with their guard state. Read once, then replaced by the `ssh-prompts` and
// `approvals` events. No typed answer is ever kept here: the password field's value goes straight to Rust.
import { listen } from '@tauri-apps/api/event'
import { reactive } from 'vue'
import { isStandalone } from './state'
import { api, type AgentEnded, type AgentView, type HoldView, type IncidentCounts, type PromptsView, type RdpPromptsView, type RdpQuestion, type SessionRow, type SyncView, type VncPromptsView, type VncQuestion } from './api'

export interface Held {
  view: HoldView
  /** `performance.now()` when the view arrived: the time left counts down from here. */
  received: number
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
  holds: [] as Held[],
  panelOpen: false,
  /** The agent launches of this login, by terminal. */
  agents: [] as AgentView[],
  /** The agents whose program ended by itself, oldest first; TerminalWorkspace.vue decides what their tabs do. */
  ended: [] as EndedAgent[],
  /** The remote sessions of this login (the sessions panel). */
  sessions: [] as SessionRow[],
  /** `performance.now()` when `sessions` arrived: the lease countdowns run from here. */
  sessionsReceived: 0,
  sessionsOpen: false,
  /** The synchronisation status; null before the first one arrives. */
  sync: null as SyncView | null,
  syncOpen: false,
  /** How many incidents wait for a decision, and the revision that tells the incident view its list is stale. */
  incidents: { open: 0, total: 0, revision: 0 } as IncidentCounts,
  /** The counts above were read once after the login: later increases are new incidents (a notification). */
  inboxRead: false,
})

function setSessions(rows: SessionRow[]): void {
  services.sessionsReceived = performance.now()
  services.sessions = rows
}

/**
 * The remote sessions, without the SSH tunnels of VNC sessions (a tunnel is part of its session, not one of its own),
 * and without the web sessions (`kind` `web`, work package 8.3) until their page exists: work package 8.4 adds `web` to
 * the row type and removes it from the list below.
 */
const HIDDEN_KINDS: readonly string[] = ['tunnel', 'web']
export const remoteSessions = (): SessionRow[] => services.sessions.filter((s) => !HIDDEN_KINDS.includes(s.kind))

/** The kinds of session whose desktop the window shows: the user takes control of them, the agents are paused. */
export type DesktopKind = 'rdp' | 'vnc'
export const isDesktopKind = (kind: SessionRow['kind']): kind is DesktopKind => kind === 'rdp' || kind === 'vnc'

/**
 * The session row with this name and kind, if it still exists. The kind matters: an SSH and an RDP session may share a
 * name (`ai-<host>`), and each kind has its own commands.
 */
export function sessionOf(name: string, kind: SessionRow['kind'] = 'ssh'): SessionRow | undefined {
  return services.sessions.find((s) => s.name === name && s.kind === kind)
}

/** The user has control of the RDP or VNC session: the agents are paused and the desktop view takes the user's input. */
export const userHasControl = (row: SessionRow | undefined): boolean => Boolean(row && isDesktopKind(row.kind) && row.paused)

/** The launch shown in the tab of `terminal`, if it is an agent's. */
export function agentOf(terminal: string | null): AgentView | undefined {
  return terminal ? services.agents.find((a) => a.terminal === terminal) : undefined
}

/** How the agent of the tab of `terminal` ended by itself, while that tab is still open. */
export function endedOf(terminal: string | null): EndedAgent | undefined {
  return terminal ? services.ended.find((e) => e.terminal === terminal) : undefined
}

/** A clean end: the program exited by itself with code 0 (the user typed `/exit`). Everything else is not. */
export function endedCleanly(e: AgentEnded): boolean {
  return e.reason === 'exited' && e.exit_code === 0 && e.signal == null
}

/** The tab of `terminal` is gone: nothing about its agent's end is kept. */
export function forgetEnded(terminal: string): void {
  const i = services.ended.findIndex((e) => e.terminal === terminal)
  if (i >= 0) services.ended.splice(i, 1)
}

function setHolds(views: HoldView[]): void {
  const now = performance.now()
  services.holds = views.map((view) => ({ view, received: now }))
}

/**
 * The synchronisation exists in this work mode. In the standalone mode it does not, and nothing of it is shown or
 * reachable: no indicator, no panel, no shortcut, no notification. The mode is known from the first snapshot of the
 * application's state; the status `disabled` says the same once it has arrived.
 */
export function syncShown(): boolean {
  return !isStandalone() && services.sync?.state !== 'disabled'
}

/** Subscribes first, then reads, so a change between the two is not lost. */
export async function initServices(): Promise<void> {
  await listen<PromptsView>('ssh-prompts', (e) => {
    services.prompts = e.payload
  })
  await listen<RdpPromptsView>('rdp-prompts', (e) => {
    services.rdpPrompts = e.payload.questions
  })
  await listen<VncPromptsView>('vnc-prompts', (e) => {
    services.vncPrompts = e.payload.questions
  })
  await listen<HoldView[]>('approvals', (e) => setHolds(e.payload))
  await listen<AgentView[]>('agents', (e) => {
    services.agents = e.payload
  })
  // Sent before the `agents` event that no longer lists the launch, so its last directory can still be read here.
  await listen<AgentEnded>('agent_ended', (e) => {
    forgetEnded(e.payload.terminal)
    services.ended.push({ ...e.payload, directory: agentOf(e.payload.terminal)?.current_directory ?? null })
  })
  await listen<SessionRow[]>('sessions', (e) => setSessions(e.payload))
  await listen<SyncView>('sync', (e) => {
    services.sync = e.payload
  })
  await listen<IncidentCounts>('incidents', (e) => {
    services.incidents = e.payload
  })
  services.prompts = await api.promptsPending()
  services.rdpPrompts = (await api.rdpPromptsPending()).questions
  services.vncPrompts = (await api.vncPromptsPending()).questions
  setHolds(await api.approvalsPending())
  services.agents = await api.agentsList()
  setSessions(await api.sessionsList())
  await readInbox()
}

/** The status and the counts of the inbox, once the services run (they are refused before the login). */
export async function readInbox(): Promise<void> {
  try {
    services.sync = await api.syncStatus()
    services.incidents = await api.incidentsCounts()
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
  services.inboxRead = false
}

/** Milliseconds left before the hold is refused. */
export function timeLeft(h: Held, now: number): number {
  return Math.max(0, h.view.remaining_ms - (now - h.received))
}
