// Incident model: one row per (device, incident id) with the latest state.
//
// Items of the `incidents` stream (the application's crates/feed/src/incidents.rs):
//   kind "incident"        the record: id, who{user,conversation}, where{system,host,session}, detected_at, route, rule,
//                          secret_type, location{origin{kind,tool,...}}, reached{model,host,disk}, state{state:"open"}, occurrences, format
//   kind "incident_state"  a decision: incident_id, state{state:"confirmed"|"dismissed", by, at}; or a decision taken back,
//                          state{state:"open", by, at}
// The newest state item wins, by number (numbers rise per device), whatever order the items are folded in. The record itself
// says "open" only until the first state item: a record sent again must not reopen a decided incident. A row whose
// `stateNumber` is the number of its record has no state item yet.
// The record never holds the secret; only identifiers,
// the rule name and the places are read here, and a marker, a correlation key and a location offset are not kept.
import type { incident } from '../../db/schema'
import { clip, int, isRecord, payloadOf, when, type ModelItem } from './util'

export type IncidentRow = typeof incident.$inferInsert & { number: number; stateNumber: number }

export const INCIDENT_STATES = ['open', 'confirmed', 'dismissed'] as const

/** Whether the secret can be a real token, by its format alone (the application's crates/secrets/src/format.rs). A hint: it never changes the state. */
export const SECRET_FORMATS = ['valid', 'invalid', 'expired', 'unknown'] as const

/** Null when the item says nothing (older applications) or a value this version does not know. */
const formatOf = (value: unknown): string | null => (SECRET_FORMATS as readonly unknown[]).includes(value) ? (value as string) : null

function stateOf(value: unknown): { state: string; by: string | null; at: Date | null } {
  const raw = isRecord(value) ? value.state : value
  const state = typeof raw === 'string' && (INCIDENT_STATES as readonly string[]).includes(raw) ? raw : 'open'
  const by = isRecord(value) ? clip(value.by) : null
  const at = isRecord(value) ? when(value.at) : null
  return state === 'open' ? { state, by: null, at: null } : { state, by, at }
}

const reach = (reached: unknown, name: string) => (isRecord(reached) ? clip(reached[name], 16) : null)

/** The row after `item`; `previous` is the stored row of the same incident, if any. Null when there is nothing to store. */
export function foldIncident(previous: IncidentRow | undefined, item: ModelItem): IncidentRow | null {
  const incidentId = item.subject
  if (!incidentId) return null
  const p = payloadOf(item)
  const skeleton: IncidentRow = previous ?? {
    deviceId: item.deviceId, incidentId, userId: item.userId, number: 0, receivedAt: item.receivedAt, occurrences: 1, state: 'open', stateNumber: 0,
  }
  if (item.rejectedRule) {
    // A refused incident item shows as such; a refused decision leaves the incident as it is.
    if (item.kind === 'incident_state') return previous ?? null
    return { ...skeleton, rejectedRule: item.rejectedRule, number: previous?.number || item.number }
  }
  const next: IncidentRow = { ...skeleton }
  if (item.kind !== 'incident_state') {
    const who = isRecord(p.who) ? p.who : {}
    const where = isRecord(p.where) ? p.where : {}
    const origin = isRecord(p.location) && isRecord(p.location.origin) ? p.location.origin : {}
    Object.assign(next, {
      userId: item.userId,
      number: item.number,
      receivedAt: item.receivedAt,
      detectedAt: when(p.detected_at),
      route: clip(p.route, 64),
      rule: clip(p.rule, 120),
      secretType: clip(p.secret_type, 64),
      whoUser: clip(who.user),
      conversation: clip(who.conversation),
      systemRef: clip(where.system),
      hostRef: clip(where.host),
      sessionRef: clip(where.session),
      originKind: clip(origin.kind, 32),
      tool: clip(origin.tool),
      occurrences: Math.max(1, int(p.occurrences) ?? 1),
      reachModel: reach(p.reached, 'model'),
      reachHost: reach(p.reached, 'host'),
      reachDisk: reach(p.reached, 'disk'),
      format: formatOf(p.format),
      rejectedRule: null,
    })
  }
  const undecided = !previous || previous.stateNumber === 0 || previous.stateNumber === previous.number
  if (item.kind === 'incident_state' ? undecided || item.number > next.stateNumber : undecided) {
    const decided = stateOf(p.state)
    // A state item that carries no state of its own must not reopen an incident.
    if (item.kind !== 'incident_state' || p.state !== undefined) {
      Object.assign(next, { state: decided.state, decidedBy: decided.by, decidedAt: decided.at, stateNumber: item.number })
    }
  }
  return next
}
