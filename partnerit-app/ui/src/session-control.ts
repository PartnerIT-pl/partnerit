// Who has control of a session: the one place that says it, for the rows of the sessions panel and the bars over the
// sessions. It imports types only, so that scripts/check-session-control.mjs can run it over every kind and case.
//
// The row's `state` alone does not say it. The core sends READY for the person's own desktop, which no agent can use,
// and for a paused SSH session; and it sends the person's own web session as PAUSED, because the pause is how the
// person's input reaches a page, although nobody was paused. So custody comes first, then the pause, then the lease.
import type { SessionHolder, SessionRow } from './api'

/** The kinds whose view sends the person's mouse and keyboard, and whose control is taken and given back. */
export type ControlKind = 'rdp' | 'vnc' | 'web'
export const isDesktopKind = (kind: SessionRow['kind']): kind is ControlKind => kind === 'rdp' || kind === 'vnc' || kind === 'web'

export const isPerson = (s: SessionRow | undefined): boolean => Boolean(s?.person)
/** The person holds the session and nobody else may act in it. */
export const heldByPerson = (s: SessionRow | undefined): boolean => Boolean(s?.person) && s!.person!.custody !== 'with_agent'
/** The person handed the session to a conversation. */
export const delegated = (s: SessionRow | undefined): boolean => s?.person?.custody === 'with_agent'
/** The person's keys reach the session: it is theirs, or they paused the conversation they handed it to. */
export const personTypes = (s: SessionRow | undefined): boolean => heldByPerson(s) || (delegated(s) && Boolean(s!.paused))
export type PersonState = 'yours' | 'requested' | 'delegated'
export function personState(s: SessionRow): PersonState {
  const c = s.person?.custody
  return c === 'with_agent' ? 'delegated' : c === 'requested' ? 'requested' : 'yours'
}

/**
 * The row of a web session that is gone, kept for a few minutes because its tunnel failed or ended on its own (job-kti1):
 * it says why, and there is nothing in it to show, to control or to count. An older core keeps no such row.
 */
export const isKept = (s: Pick<SessionRow, 'kind' | 'state' | 'web'> | undefined): boolean =>
  s?.kind === 'web' && s.state === 'ENDED' && (s.web?.tunnel_state?.state === 'ended' || s.web?.tunnel_state?.state === 'failed')

/**
 * The user has control of the RDP, VNC or web session: the agents are paused and the desktop view takes the user's input.
 * A person's own session (a row with `person`, design direct-connect.md 6.4) is under the person's control while it is in the
 * person's custody, without any pause; once handed over, like an agent's session, only while the person paused it.
 */
export const userHasControl = (row: SessionRow | undefined): boolean => Boolean(row && isDesktopKind(row.kind) && !isKept(row) && (row.paused || heldByPerson(row)))

export interface SessionControl {
  /**
   * `you`: the person, and no agent can act; `agent`: the conversation `agent`; `free`: no conversation holds it, so any
   * agent may take it; `none`: there is nothing to control (a tunnel, a session that ended).
   */
  who: 'you' | 'agent' | 'free' | 'none'
  why: 'own' | 'requested' | 'paused' | 'pausedByAgent' | 'handedOver' | 'held' | 'free' | 'ended' | 'tunnel'
  /** `who` agent: the one in control; `requested`: the one that asks; paused: the one that waits, when there is one. */
  agent: SessionHolder | null
  /** Since when the agents are paused; null when they are not. */
  pausedSince: number | null
}

export function controlOf(s: SessionRow): SessionControl {
  const say = (who: SessionControl['who'], why: SessionControl['why'], agent: SessionHolder | null = null, pausedSince: number | null = null): SessionControl => ({ who, why, agent, pausedSince })
  if (s.kind === 'tunnel') return say('none', 'tunnel')
  if (s.state === 'ENDED' || s.state === 'CLOSED') return say('none', 'ended')
  if (heldByPerson(s)) return personState(s) === 'requested' ? say('you', 'requested', s.person!.request) : say('you', 'own')
  const agent = delegated(s) ? s.person!.delegate : s.holder
  // An agent can pause a desktop itself and leave it to the person (`by` is then `agent`, else the person's label).
  if (s.paused) return say('you', isDesktopKind(s.kind) && s.paused.by === 'agent' ? 'pausedByAgent' : 'paused', agent, s.paused.since_ms)
  if (delegated(s)) return say('agent', 'handedOver', agent)
  return agent ? say('agent', 'held', agent) : say('free', 'free')
}

/**
 * The session waits for the person: an agent asks for it, an agent paused it and left it to them, or (`askedInPage`, a
 * web session) its agent asked for something the person does in the page. A session the person took waits for nobody's
 * answer, so it does not count. The top bar counts these (owner's decision 3 of 2026-12-16).
 */
export const waitsForPerson = (s: SessionRow, askedInPage = false): boolean => {
  const { who, why } = controlOf(s)
  return who !== 'none' && (why === 'requested' || why === 'pausedByAgent' || askedInPage)
}

/** `NO_SHELL_…`: the login ended without a shell that the core knows, and what the screen shows instead. */
export type ShellState = 'READY' | 'BUSY' | 'NO_SHELL_PROGRAM' | 'NO_SHELL_PROMPT' | 'NO_SHELL_UNCLEAR' | 'BLOCKED' | 'CONNECTING'

/**
 * What an SSH session's shell is doing, beside who has control; null for the other kinds and for an ended session. The core calls
 * a session without a known shell BUSY too, although no command runs; what it does not tell apart (an older core never does) is
 * not guessed. A session blocked after an error says so first.
 */
export function shellOf(s: SessionRow): ShellState | null {
  if (s.kind !== 'ssh') return null
  if (s.no_shell && (s.state === 'BUSY' || s.state === 'READY')) return s.no_shell_shows === 'program' ? 'NO_SHELL_PROGRAM' : s.no_shell_shows === 'prompt' ? 'NO_SHELL_PROMPT' : 'NO_SHELL_UNCLEAR'
  return s.state === 'READY' || s.state === 'BUSY' || s.state === 'BLOCKED' || s.state === 'CONNECTING' ? s.state : null
}

/**
 * The person's sessions that an agent had and gave back since the last look, with the agent; `held` keeps who has each
 * session between the looks. A row that is gone is forgotten: a later session of the same name is another one.
 */
export function givenBack(held: Map<string, SessionHolder | null>, rows: readonly { key: string; name: string; delegate: SessionHolder | null }[]): { key: string; name: string; agent: SessionHolder }[] {
  const back = rows.flatMap(({ key, name, delegate }) => {
    const agent = held.get(key)
    return agent && !delegate ? [{ key, name, agent }] : []
  })
  held.clear()
  for (const r of rows) held.set(r.key, r.delegate)
  return back
}
