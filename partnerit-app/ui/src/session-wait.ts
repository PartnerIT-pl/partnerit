// What of the sessions waits for the person, in one place: the Sessions button counts it and the Sessions panel lists it
// first, so the number and the list always agree. Which session waits is said by `waitsForPerson` (session-control.ts).
import { leftDisplays, leftKey } from './agent-programs'
import { itemKey } from './cores'
import type { SessionRow } from './api'
import { hostQuestionOf } from './host-questions'
import { handover, questionKey, type HandoverQuestion } from './person-sessions'
import { askedInPage, remoteSessions } from './services'
import { waitsForPerson } from './session-control'
import { connectAsks, connectKey } from './workspace-questions'

export const sessionKey = (s: Pick<SessionRow, 'kind' | 'name' | 'core'>): string => itemKey(s.core, `${s.kind}:${s.name}`)

/** The sessions of the core in use that wait for the person. */
export const waitingSessions = (): SessionRow[] => remoteSessions().filter((s) => waitsForPerson(s, s.kind === 'web' && Boolean(askedInPage(s.name, s.core ?? null))) || Boolean(hostQuestionOf(s.kind, s.name, s.core)))

/** The agents' questions whose session has no waiting row: of another core, or of a session that is not listed yet. */
export function looseQuestions(): HandoverQuestion[] {
  const rows = new Set(waitingSessions().map(sessionKey))
  return handover.questions.filter((q) => !rows.has(itemKey(q.core, `${q.protocol}:${q.session}`)))
}

/** The keys of everything that waits, without duplicates: the sessions, the questions without a row, the agents that
 *  wait to connect outside their workspace, and the programs an ended agent left running. */
export const waitingKeys = (): string[] => [...waitingSessions().map(sessionKey), ...looseQuestions().map((q) => `question:${questionKey(q)}`), ...connectAsks.questions.map((q) => `connect:${connectKey(q)}`), ...leftDisplays().map(leftKey)]
