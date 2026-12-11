// Server-side check of an audit record's own hash. Plain TypeScript (no Nuxt auto-imports).
//
// The window hashes the bytes of the stored line, never a re-serialisation (crates/audit/src/chain.rs): the hash is the
// SHA-256 of the line without its closing `,"hash":"<64 hex>"}`. The server receives the record parsed, not the line, so
// it rebuilds the bytes: the twelve fields in the writer's fixed order (crates/audit/src/writer.rs `body`), each value as
// compact JSON. serde_json and JSON.stringify write strings the same way (the same short escapes for `"` `\` and the
// control characters, `\u00xx` in lowercase for the others, everything else as it is) and integers the same way.
//
// Where the rebuild cannot be trusted a record is "unverifiable", not "mismatched", so that a limit of this check never
// accuses the window:
//  - a stub (`withheld`): the window cut `data` out of it (crates/feed/src/audit.rs), so the hashed bytes are gone;
//  - a payload without a well-formed `hash` (the chain check reports that as `malformed_record`).
// Known limits (they can only cause a flag, never hide one): an object key that is an integer ("10") is reordered by
// JavaScript on parse, and an integer beyond 2^53 loses digits; a record that has either hashes differently here.
//
// Deliberate difference from the window: it hashes `data` with its keys sorted (documented in crates/audit/src/lib.rs),
// but the order the keys reach the server in depends on the feeder's serde_json features, so both the received order and
// the sorted order are tried and either one counts.
import { createHash } from 'node:crypto'

const HEADER = ['v', 'seq', 'prev', 'ts', 'device', 'user', 'conversation', 'system', 'host', 'session', 'kind'] as const
const FIELDS = new Set<string>([...HEADER, 'data', 'hash'])
const HEX64 = /^[0-9a-f]{64}$/

export type HashCheck = 'ok' | 'mismatch' | 'unverifiable'

const sha256 = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex')

/** The value with the keys of every object sorted by their UTF-8 bytes (Rust's BTreeMap order). */
function sorted(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sorted)
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')))
    return Object.fromEntries(entries.map(([key, inner]) => [key, sorted(inner)]))
  }
  return value
}

/** The bytes the window hashed for this record, given the `data` as it should be written. */
function bodyOf(payload: Record<string, unknown>, data: unknown): string {
  const ordered: Record<string, unknown> = {}
  for (const key of HEADER) ordered[key] = payload[key]
  ordered.data = data
  // JSON.stringify drops a key whose value is undefined; the check below has already required every field to be present.
  return JSON.stringify(ordered).slice(0, -1)
}

/** Recomputes the hash of a record the way the window computes it and compares it with the one the record carries. */
export function checkAuditHash(payload: Record<string, unknown>): HashCheck {
  const claimed = payload.hash
  if (typeof claimed !== 'string' || !HEX64.test(claimed)) return 'unverifiable'
  if (payload.withheld !== undefined) return 'unverifiable'
  // The writer writes exactly these fields. One missing or an extra one cannot be the line that was hashed.
  const complete = HEADER.every((key) => key in payload) && 'data' in payload
  if (!complete || Object.keys(payload).some((key) => !FIELDS.has(key))) return 'mismatch'
  const data = payload.data
  if (data === null || typeof data !== 'object' || Array.isArray(data)) return 'mismatch'
  if (sha256(bodyOf(payload, data)) === claimed) return 'ok'
  return sha256(bodyOf(payload, sorted(data))) === claimed ? 'ok' : 'mismatch'
}
