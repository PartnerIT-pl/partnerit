// Audit model: one row per item of the `audit` stream. The record is the application's own line of the audit log
// (crates/audit): v, seq, prev, ts, device, user, conversation, system, host, session, kind, data, hash. A stub of
// crates/feed/src/audit.rs carries `withheld{reason}` and an empty `data`.
//
// Chain state per device (`chainState`): the intake keeps `sync_stream.last_number` / `last_hash` and writes a
// `chain_break` flag for every record whose `prev` is not the hash of the record before it, and for one whose own hash is
// not the one recomputed from its content (`bad_hash`, server/lib/audit-hash.ts). A break does not stop the stream: the
// chain head moves on to the record that broke it (the hash it carries), so one tampered or lost record is one flag, not
// one for each record after it. A break is reported at the record where the chain resumes, which may be after a lost one.
import type { auditRecord } from '../../db/schema'
import { coreOf } from '../device-labels'
import { clip, int, isRecord, payloadOf, when, type ModelItem } from './util'

export type AuditRow = typeof auditRecord.$inferInsert

const APPROVAL_OUTCOMES: Record<string, string> = { approval_approved: 'approved', approval_cancelled: 'cancelled', approval_timed_out: 'timed_out' }

/** The server a record is about: `data.context.server` (crates/audit/src/server.rs), or null for a record without one. */
function serverOf(data: Record<string, unknown>): string | null {
  return isRecord(data.context) && typeof data.context.server === 'string' ? clip(data.context.server, 260) : null
}

/**
 * The outcome of a record whose kind says it in its name (`ssh_command_blocked`, `web_origin_refused`, `rdp_connect_failed`,
 * `web_crashed`, `web_secret_cancelled`), so that the filter "refused" finds every refusal. The window gives the same
 * records an outcome by the same names (`scripts/audit-kinds.mjs` finds the kinds in its sources and wants one for each);
 * what the window decides from the content of a record (an exit code, a reason) is not known here.
 */
export function outcomeByName(kind: string): string | null {
  if (/(^|_)(refused|blocked|denied|rejected)(_|$)/.test(kind)) return 'refused'
  if (/(^|_)(failed|crashed|timeout)(_|$)/.test(kind)) return 'error'
  if (/(^|_)timed_out(_|$)/.test(kind)) return 'timed_out'
  if (/(^|_)cancelled(_|$)/.test(kind)) return 'cancelled'
  return null
}

export function foldAudit(item: ModelItem): AuditRow {
  const p = payloadOf(item)
  const data = isRecord(p.data) ? p.data : {}
  const kind = clip(p.kind, 64) ?? item.kind
  const outcomeStatus = isRecord(data.outcome) ? clip(data.outcome.status, 16) : null
  const withheld = isRecord(p.withheld) ? clip(p.withheld.reason, 32) : null
  return {
    deviceId: item.deviceId,
    number: item.number,
    userId: item.userId,
    receivedAt: item.receivedAt,
    seq: int(p.seq) ?? (item.object !== null && /^\d+$/.test(item.object) && Number.isSafeInteger(Number(item.object)) ? Number(item.object) : null),
    ts: when(p.ts),
    kind,
    whoUser: clip(p.user),
    conversation: clip(p.conversation),
    systemRef: clip(p.system),
    hostRef: clip(p.host),
    sessionRef: clip(p.session),
    tool: clip(data.tool),
    outcome: kind === 'tool_call_finished' ? outcomeStatus : kind ? (APPROVAL_OUTCOMES[kind] ?? outcomeByName(kind)) : null,
    hash: clip(p.hash, 64),
    withheld,
    rejectedRule: item.rejectedRule,
    core: coreOf(p),
    serverRef: serverOf(data),
  }
}

export interface ChainBreak {
  number: number
  reason: string | null
}

export interface ChainState {
  /** The highest stored number of the device's audit stream. */
  stored: number
  /** The chain is unbroken from number 1 up to this number (equal to `stored` when nothing broke; 0 when the first record already broke it). */
  continuous_to: number
  intact: boolean
  /** The records whose `prev` did not match, in order of number (at most `limit`), and how many there are. */
  breaks: ChainBreak[]
  break_count: number
  head: string | null
}

/** How many breaks of a device the chain views list. */
export const CHAIN_BREAKS_SHOWN = 50

/**
 * Summarises one device's stream from its row of `sync_stream` and its `chain_break` flags. `breaks` may be only the
 * first ones by number (the query reads no more than `limit` per device); `total` is then the count of all of them.
 */
export function chainState(stream: { lastNumber: number; lastHash: string | null }, breaks: ChainBreak[], limit = CHAIN_BREAKS_SHOWN, total = breaks.length): ChainState {
  const sorted = [...breaks].sort((a, b) => a.number - b.number)
  const first = sorted[0]?.number ?? null
  return {
    stored: stream.lastNumber,
    continuous_to: first === null ? stream.lastNumber : first - 1,
    intact: first === null,
    breaks: sorted.slice(0, limit),
    break_count: total,
    head: stream.lastHash,
  }
}
