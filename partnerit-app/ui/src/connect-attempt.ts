// The person's attempts to connect while they run (owner's decision of 2026-12-15, point 6; job-lt3t): what the window
// needs to show an attempt, its question in the place of the Connect dialog instead of over it, and to stop it.
//
// How to use it: `startAttempt(kind, core, target)`, then the open command with `attempt: a.id`. The core says the name
// of the session before it asks anything (`user-open-attempt`), so `questionOf(a)` is the open question of this attempt,
// whichever queue it is in (a VNC connection through a tunnel asks for the SSH host's password in the SSH queue).
// `cancelAttempt(a)` stops it: the client ends, the question goes, no host is recorded, and an RDP or VNC command that
// still waits rejects with the kind `cancelled`. When it answers, nothing of the attempt arrives any more.
//
// When it is over: RDP and VNC with their command (`endAttempt` in the caller's `finally`); SSH and web later than their
// command, because the login or the page goes on in the tab. For those call `followAttempt(a)` when the command has
// answered: the attempt leaves the list when the session's row says that the login finished, or when the session is gone.
import { reactive, watch } from 'vue'
import { listenCore, type Question, type RdpQuestion, type VncQuestion, type WebQuestion } from './api'
import { personApi, personRow, type PersonKind } from './person-sessions'
import { services } from './services'

export interface ConnectAttempt {
  id: string
  kind: PersonKind
  core: string | null
  /** What the person connects to, as they typed or chose it (shown, never parsed). */
  target: string
  /** The session, once the core has named it. */
  session: string | null
  cancelling: boolean
  /** The open command has answered and the login goes on (SSH, web). */
  following: boolean
}

export type AttemptQuestion =
  | { queue: 'ssh'; question: Question }
  | { queue: 'rdp'; question: RdpQuestion }
  | { queue: 'vnc'; question: VncQuestion }
  | { queue: 'web'; question: WebQuestion }

/** `asking`: the attempt waits for the person's answer. */
export type AttemptPhase = 'connecting' | 'asking' | 'cancelling'

export const connecting = reactive({ attempts: [] as ConnectAttempt[] })

export function startAttempt(kind: PersonKind, core: string | null, target: string): ConnectAttempt {
  connecting.attempts.push({ id: crypto.randomUUID(), kind, core, target, session: null, cancelling: false, following: false })
  // The reactive one, so the caller sees the session's name arrive.
  return connecting.attempts[connecting.attempts.length - 1]
}

export function endAttempt(a: ConnectAttempt): void {
  connecting.attempts = connecting.attempts.filter((x) => x.id !== a.id)
}

export function followAttempt(a: ConnectAttempt): void {
  a.following = true
  // A login that failed before the list of sessions showed its row leaves nothing to follow.
  setTimeout(() => {
    if (!a.cancelling && !personRow(a.kind, a.session, a.core)) endAttempt(a)
  }, 5000)
}

/** The attempt a question belongs to, so the usual question dialogs can leave it to the view of the attempt. */
export const attemptOf = (q: { core?: string; session: string }): ConnectAttempt | undefined =>
  connecting.attempts.find((a) => a.session === q.session && (a.core ?? null) === (q.core ?? null))

/** The open question of the attempt: the oldest one, the tunnel's before the desktop's. */
export function questionOf(a: ConnectAttempt): AttemptQuestion | null {
  const mine = (q: { core?: string; session: string }) => attemptOf(q)?.id === a.id
  const ssh = services.prompts.questions.find(mine)
  if (ssh) return { queue: 'ssh', question: ssh }
  const rdp = services.rdpPrompts.find(mine)
  if (rdp) return { queue: 'rdp', question: rdp }
  const vnc = services.vncPrompts.find(mine)
  if (vnc) return { queue: 'vnc', question: vnc }
  const web = services.webPrompts.find(mine)
  return web ? { queue: 'web', question: web } : null
}

export const phaseOf = (a: ConnectAttempt): AttemptPhase => (a.cancelling ? 'cancelling' : questionOf(a) ? 'asking' : 'connecting')

/**
 * Stops the attempt and waits until it has ended. `cancelled`: nothing is left. `finished`: it had connected or failed
 * before; a session that connected stays open. Rejects when the core could not be asked: the attempt goes on.
 */
export async function cancelAttempt(a: ConnectAttempt): Promise<'cancelled' | 'finished' | 'unknown'> {
  a.cancelling = true
  try {
    const { state } = await personApi.openCancel(a.id, a.core)
    endAttempt(a)
    return state
  } catch (e) {
    a.cancelling = false
    throw e
  }
}

/** Called once, as the window starts (App.vue). */
export async function initConnectAttempts(): Promise<void> {
  await listenCore<{ attempt: string; protocol: PersonKind; session: string }>('user-open-attempt', (e) => {
    const a = connecting.attempts.find((x) => x.id === e.attempt)
    if (a) a.session = e.session
  })
  // A row is seen at least once before its absence means that the session ended: the list may come after the answer.
  const seen = new Set<string>()
  watch(
    () => connecting.attempts.filter((a) => a.following && a.session).map((a) => ({ a, row: personRow(a.kind, a.session, a.core) })),
    (list) => {
      for (const { a, row } of list) {
        if (row) seen.add(a.id)
        if (row ? row.person?.logged_in || row.state === 'ENDED' : seen.has(a.id)) {
          seen.delete(a.id)
          endAttempt(a)
        }
      }
    },
  )
}

/** The login ended: the core ends every session itself. */
export function resetConnectAttempts(): void {
  connecting.attempts = []
}
