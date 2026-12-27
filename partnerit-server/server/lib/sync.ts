// Synchronisation intake: validation of a batch and its storage. Plain TypeScript (no Nuxt auto-imports) so it can be
// tested apart from the HTTP layer.
//
// Wire format (version 1), one stream per request:
//   {"v":1,"stream":"audit|beads|incidents|kb","items":[{"number":N,"sha256":"<64 hex>","payload":{...}}, ...]}
// Numbers are assigned by the client, per device and stream, from 1, one after another. `sha256` is the client's hash of
// the payload text it holds; the server does not recompute it (JSON is not stored byte for byte) but compares it between
// repeats, so a different payload under a stored number is found.
import { createHash } from 'node:crypto'
import { and, asc, between, eq, sql } from 'drizzle-orm'
import type { Db } from './db'
import { syncFlag, syncItem, syncStream } from '../db/schema'
import { SYNC_MAX_ITEMS_PER_BATCH, SYNC_MAX_ITEM_BYTES, SYNC_STREAMS, type SyncStream } from './constants'
import { applyToModels } from './models/rebuild'
import { canonicalIds, isRecord } from './models/util'
import { deletedSystemsKnownTo, HOSTS_MERGED, HOSTS_MOVED } from './models/registry'
import { checkAuditHash, type HashCheck } from './audit-hash'
import { ensureAllowed } from './resource-auth'
import { findSecret } from './secret-check'

export class SyncRequestError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly extra: Record<string, unknown> = {},
  ) {
    super(message)
  }
}

export interface BatchItem {
  number: number
  sha256: string
  payload: Record<string, unknown>
  /** Audit stream only: whether the record's own hash was recomputed and matched (see audit-hash.ts). Set by `parseBatch`. */
  hashCheck?: HashCheck
}
export interface Batch {
  stream: SyncStream
  items: BatchItem[]
}

const HEX64 = /^[0-9a-f]{64}$/
const bad = (code: string, message: string, extra: Record<string, unknown> = {}) => new SyncRequestError(400, code, message, extra)

const MAX_PAYLOAD_DEPTH = 64
const NUL = /\u0000/g

/** A text that `jsonb` can hold: NUL as the text `\u0000`, and the half of a surrogate pair that stands alone as U+FFFD. */
function storable(text: string): string {
  const noNul = text.includes('\u0000') ? text.replace(NUL, '\\u0000') : text
  return noNul.isWellFormed() ? noNul : noNul.toWellFormed()
}

/**
 * The payload with every NUL character (U+0000) in a string or a key replaced by the text `\u0000`, and every half of a
 * surrogate pair that stands alone (a JSON text may escape one) replaced by U+FFFD. PostgreSQL's `jsonb` can hold neither,
 * so an item that carries one would fail the insert, the whole batch with it, and the device could not upload anything after
 * it. A `log_recovered` record of the audit log describes a fragment that ends in a NUL (offset,
 * length and digest only, the application does not upload the fragment itself), but text recorded elsewhere may hold one
 * too. The hash of the item is the client's and is kept as it is. A payload nested deeper than a record ever is is
 * refused (400) instead of walked.
 */
export function withoutNul(value: unknown, number: number, depth = 0): unknown {
  if (typeof value === 'string') return storable(value)
  if (value === null || typeof value !== 'object') return value
  if (depth > MAX_PAYLOAD_DEPTH) throw bad('invalid_item', `item ${number}: the payload is nested deeper than ${MAX_PAYLOAD_DEPTH} levels`, { number })
  if (Array.isArray(value)) return value.map((entry) => withoutNul(entry, number, depth + 1))
  return Object.fromEntries(Object.entries(value).map(([key, entry]) => [storable(key), withoutNul(entry, number, depth + 1)]))
}

/** Checks the shape of a parsed body. Throws SyncRequestError (400, or 413 for the size limits). */
export function parseBatch(body: unknown): Batch {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw bad('invalid_request', 'the body must be a JSON object')
  const { v, stream, items } = body as Record<string, unknown>
  if (v !== 1) throw bad('unsupported_version', 'only version 1 is supported')
  if (typeof stream !== 'string' || !(SYNC_STREAMS as readonly string[]).includes(stream)) {
    throw bad('unknown_stream', `the stream must be one of: ${SYNC_STREAMS.join(', ')}`)
  }
  if (!Array.isArray(items) || items.length === 0) throw bad('invalid_request', 'items must be a non-empty array')
  if (items.length > SYNC_MAX_ITEMS_PER_BATCH) {
    throw new SyncRequestError(413, 'batch_too_large', `a batch holds at most ${SYNC_MAX_ITEMS_PER_BATCH} items`, { limit: SYNC_MAX_ITEMS_PER_BATCH })
  }
  const parsed: BatchItem[] = []
  for (const [index, raw] of items.entries()) {
    const item = raw as Record<string, unknown> | null
    const number = item?.number
    if (!item || typeof item !== 'object' || typeof number !== 'number' || !Number.isSafeInteger(number) || number < 1) {
      throw bad('invalid_item', `item ${index} has no valid number (an integer from 1)`, { index })
    }
    if (typeof item.sha256 !== 'string' || !HEX64.test(item.sha256)) throw bad('invalid_item', `item ${number} has no valid sha256 (64 lowercase hex digits)`, { number })
    const payload = item.payload
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw bad('invalid_item', `item ${number} has no payload object`, { number })
    const size = Buffer.byteLength(JSON.stringify(payload), 'utf8')
    if (size > SYNC_MAX_ITEM_BYTES) {
      throw new SyncRequestError(413, 'item_too_large', `item ${number} is ${size} bytes; the limit is ${SYNC_MAX_ITEM_BYTES}`, { number, limit: SYNC_MAX_ITEM_BYTES })
    }
    const previous = parsed[parsed.length - 1]
    if (previous && number !== previous.number + 1) throw bad('not_consecutive', `item numbers must rise by one; ${number} follows ${previous.number}`, { number })
    // The hash is recomputed from the payload as received: `withoutNul` below rewrites a NUL, which the window had escaped in the hashed line.
    const hashCheck = stream === 'audit' ? checkAuditHash(payload as Record<string, unknown>) : undefined
    const kept = withoutNul(payload, number) as Record<string, unknown>
    // An audit record and an incident are kept word for word; the others name systems and hosts that the server looks up by identifier.
    parsed.push({ number, sha256: item.sha256, payload: stream === 'audit' || stream === 'incidents' ? kept : canonicalIds(kept), hashCheck })
  }
  const batch = { stream: stream as SyncStream, items: parsed }
  for (const item of parsed) indexOf(batch.stream, item) // validates the identifiers the stream needs
  return batch
}

const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i

interface Indexed {
  kind: string | null
  subject: string | null
  object: string | null
}

const text = (value: unknown): string | null => (typeof value === 'string' && value.length > 0 && value.length <= 200 ? value : typeof value === 'number' && Number.isFinite(value) ? String(value) : null)

/** The identifiers an item is indexed by. Throws 400 when a stream's required identifier is missing. */
export function indexOf(stream: SyncStream, item: BatchItem): Indexed {
  const p = item.payload
  const need = (value: string | null, name: string) => {
    if (value === null) throw bad('invalid_item', `item ${item.number}: the payload of the ${stream} stream needs "${name}"`, { number: item.number })
    return value
  }
  switch (stream) {
    case 'audit': {
      // Two records are looked up by the two identifiers they join: a merge of host records when one is deleted
      // (server/lib/models/registry.ts `mergesOf`), a move of hosts when an issue it took is shown (server/lib/manager/issues.ts).
      const kind = text(p.kind)
      const data = isRecord(p.data) ? p.data : null
      const [from, to] = kind === HOSTS_MERGED ? [data?.absorbed, data?.kept] : kind === HOSTS_MOVED ? [data?.from, data?.to] : []
      // The fold follows merges from record to record, so one that joins anything but two records is refused.
      if (kind === HOSTS_MERGED) for (const [name, id] of [['absorbed', from], ['kept', to]] as const) {
        if (id !== undefined && id !== null && !(typeof id === 'string' && UUID.test(id))) throw bad('invalid_item', `item ${item.number}: "${name}" of ${HOSTS_MERGED} is not the identifier of a host record`, { number: item.number })
      }
      const subject = text(from)?.toLowerCase()
      const object = text(to)?.toLowerCase()
      return subject && object ? { kind, subject, object } : { kind, subject: null, object: text(p.seq) }
    }
    case 'beads': // one item per journal event of one Beads database; kind "snapshot" restarts the server's copy of it
      return { kind: text(p.kind) ?? 'event', subject: need(text(p.database_id), 'database_id'), object: text(p.seq) }
    case 'incidents':
      return { kind: text(p.kind), subject: need(text(p.incident_id), 'incident_id'), object: null }
    case 'kb': {
      const object = text(p.fact_id) ?? text(p.document_id)
      return { kind: text(p.kind), subject: need(text(p.system_id), 'system_id'), object: need(object, 'fact_id or document_id') }
    }
    case 'registry': { // one item per change of the application's registry of hosts and systems (crates/feed/src/registry.rs)
      const kind = need(text(p.kind), 'kind')
      const host = text(p.host_id)
      const system = text(p.system_id)
      // A `workspace_*` item names its workspace in `workspace_id` (it also carries it in `system_id`, so that a server that
      // predates workspaces stores it); the workspace is the subject, not a system.
      const workspace = kind.startsWith('workspace_') ? text(p.workspace_id) : null
      if (workspace) return { kind, subject: workspace, object: null }
      return { kind, subject: need(host ?? system, 'host_id or system_id'), object: host ? system : null }
    }
  }
}

/**
 * The identifiers of an item the secret check refused. The payload of such an item is not stored, and these fields come
 * from that payload, so one that itself looks like a secret is dropped too.
 */
export function indexOfRejected(stream: SyncStream, item: BatchItem): Indexed {
  const ix = indexOf(stream, item)
  const clean = (value: string | null) => (value !== null && findSecret(value) === null ? value : null)
  return { kind: clean(ix.kind), subject: clean(ix.subject), object: clean(ix.object) }
}

export const auditGenesis = (device: string) => createHash('sha256').update(`partnerit-audit-genesis-v1:${device}`, 'utf8').digest('hex')

/** Chain rule of crates/audit/tests/verify_chain.mjs: `prev` is the hash of the record before, or the genesis value for the first. */
function checkLink(device: string, lastHash: string | null, payload: Record<string, unknown>, hashCheck?: HashCheck): { ok: true; hash: string } | { ok: false; reason: string; hash: string | null; expected: string; got: unknown } {
  const expected = lastHash ?? auditGenesis(device)
  const hash = typeof payload.hash === 'string' && HEX64.test(payload.hash) ? payload.hash : null
  if (hash === null) return { ok: false, reason: 'malformed_record', hash, expected, got: payload.prev }
  if (payload.prev !== expected) return { ok: false, reason: lastHash === null ? 'bad_start' : 'broken_link', hash, expected, got: payload.prev }
  if (payload.device !== device) return { ok: false, reason: 'device_changed', hash, expected, got: payload.prev }
  // The link holds but the record is not the one that was hashed: a changed body under an unchanged hash. The stream goes
  // on like after any other break (the record is stored as evidence, one flag).
  if (hashCheck === 'mismatch') return { ok: false, reason: 'bad_hash', hash, expected, got: payload.prev }
  return { ok: true, hash }
}

export type ItemStatus = 'stored' | 'duplicate' | 'conflict' | 'rejected'
export interface ItemResult {
  number: number
  status: ItemStatus
  rule?: string
  stored_sha256?: string
  offered_sha256?: string
}
export type StoreOutcome =
  | { gap: false; acked: number; results: ItemResult[]; chainBreaks: number[]; deletedSystems: Array<{ systemId: string; deletedAt: Date }> }
  | { gap: true; expected: number; acked: number }

export interface Uploader {
  userId: string
  deviceId: string
  /**
   * The state of the user and the device is read again inside the transaction of the write (`ensureAllowed`, under a share
   * lock), for a token issued at `issuedAt`: the token was checked when the request arrived, and the body may have been read
   * long after. Throws `AuthFailure` and stores nothing when the device was revoked, the user banned or removed, or the
   * tickets voided in the meantime.
   */
  recheck?: { issuedAt: number }
}

/**
 * The systems the items of a batch are about: those of `kb` and `registry` items and of Beads databases. Audit and incident
 * records are kept for a deleted system too, and a system the batch itself deletes is not reported to its sender.
 */
function systemsNamed(batch: Batch): string[] {
  const named = new Set<string>()
  const deleted = new Set<string>()
  for (const item of batch.items) {
    const p = isRecord(item.payload) ? item.payload : {}
    const kind = typeof p.kind === 'string' ? p.kind : ''
    let id: unknown = null
    if (batch.stream === 'beads') id = typeof p.database_id === 'string' && p.database_id.startsWith('system:') ? p.database_id.slice('system:'.length) : null
    else if (batch.stream === 'kb' || (batch.stream === 'registry' && !kind.startsWith('workspace_'))) id = p.system_id
    if (typeof id !== 'string') continue
    ;(kind === 'system_deleted' && batch.stream === 'registry' ? deleted : named).add(id.toLowerCase())
  }
  return [...named].filter((id) => !deleted.has(id))
}

/** The highest stored number of every stream of a device (0 for a stream with nothing yet). */
export async function streamState(db: Db, deviceId: string): Promise<Record<SyncStream, number>> {
  const rows = await db.select({ stream: syncStream.stream, last: syncStream.lastNumber }).from(syncStream).where(eq(syncStream.deviceId, deviceId))
  const state = Object.fromEntries(SYNC_STREAMS.map((s) => [s, 0])) as Record<SyncStream, number>
  for (const row of rows) if (row.stream in state) state[row.stream as SyncStream] = row.last
  return state
}

/**
 * Stores a batch. One transaction under a per-(device, stream) lock, so two uploads of the same stream are applied one
 * after the other. Nothing is stored when the batch leaves a gap.
 */
export function storeBatch(db: Db, who: Uploader, batch: Batch): Promise<StoreOutcome> {
  return db.transaction(async (tx) => {
    await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${`sync:${who.deviceId}:${batch.stream}`}, 0))`)
    if (who.recheck) await ensureAllowed(tx as unknown as Db, who.userId, who.deviceId, who.recheck.issuedAt, { lock: true })
    const [state] = await tx
      .select()
      .from(syncStream)
      .where(and(eq(syncStream.deviceId, who.deviceId), eq(syncStream.stream, batch.stream)))
    const acked = state?.lastNumber ?? 0
    const first = batch.items[0]!.number
    if (first > acked + 1) return { gap: true as const, expected: acked + 1, acked }

    const results: ItemResult[] = []
    const chainBreaks: number[] = []
    // Numbers already stored: compare hashes.
    const lastOld = Math.min(batch.items[batch.items.length - 1]!.number, acked)
    const stored =
      first <= acked
        ? await tx
            .select({ number: syncItem.number, sha256: syncItem.sha256, rule: syncItem.rejectedRule })
            .from(syncItem)
            .where(and(eq(syncItem.deviceId, who.deviceId), eq(syncItem.stream, batch.stream), between(syncItem.number, first, lastOld)))
            .orderBy(asc(syncItem.number))
        : []
    const storedByNumber = new Map(stored.map((row) => [row.number, row]))
    const flags: Array<typeof syncFlag.$inferInsert> = []
    const rows: Array<typeof syncItem.$inferInsert> = []
    let lastHash = state?.lastHash ?? null

    for (const item of batch.items) {
      if (item.number <= acked) {
        const old = storedByNumber.get(item.number)
        if (!old) continue // cannot happen: the stream has no gaps
        if (old.sha256 === item.sha256) {
          results.push(old.rule ? { number: item.number, status: 'rejected', rule: old.rule } : { number: item.number, status: 'duplicate' })
        } else {
          results.push({ number: item.number, status: 'conflict', stored_sha256: old.sha256, offered_sha256: item.sha256 })
          flags.push({
            kind: 'conflict', deviceId: who.deviceId, userId: who.userId, stream: batch.stream, number: item.number,
            fingerprint: item.sha256, detail: { stored_sha256: old.sha256, offered_sha256: item.sha256 },
          })
        }
        continue
      }
      const rule = findSecret(item.payload)
      const link = batch.stream === 'audit' ? checkLink(who.deviceId, lastHash, item.payload, item.hashCheck) : null
      if (link && !link.ok) {
        chainBreaks.push(item.number)
        flags.push({
          kind: 'chain_break', deviceId: who.deviceId, userId: who.userId, stream: batch.stream, number: item.number,
          // Only a hash-shaped value is recorded: `prev` is client text, and a refused payload must leave nothing behind.
          detail: { reason: link.reason, expected_prev: link.expected, got_prev: typeof link.got === 'string' && HEX64.test(link.got) ? link.got : null, ...(item.hashCheck === 'mismatch' ? { hash_mismatch: true } : {}) },
        })
      }
      // The chain head moves to the record that broke the chain (also to one with a bad hash): the next record links to the
      // hash this one carries, so a lost or altered record is one flag and not one for every record after it. A record
      // without a usable hash (`malformed_record`) leaves the head where it was; the record after it is flagged as well.
      if (link?.hash) lastHash = link.hash
      const ix = rule ? indexOfRejected(batch.stream, item) : indexOf(batch.stream, item)
      if (rule) {
        // The row keeps the number (the stream stays gapless) but not the payload.
        results.push({ number: item.number, status: 'rejected', rule })
        rows.push({ deviceId: who.deviceId, userId: who.userId, stream: batch.stream, number: item.number, sha256: item.sha256, ...ix, payload: null, rejectedRule: rule })
        flags.push({
          kind: 'secret_suspected', deviceId: who.deviceId, userId: who.userId, stream: batch.stream, number: item.number, detail: { rule },
        })
      } else {
        results.push({ number: item.number, status: 'stored' })
        rows.push({ deviceId: who.deviceId, userId: who.userId, stream: batch.stream, number: item.number, sha256: item.sha256, ...ix, payload: item.payload })
      }
    }
    if (rows.length > 0) {
      const inserted = await tx.insert(syncItem).values(rows).returning()
      // The read models of the manager's views, folded from exactly the items stored now (a repeat stores nothing).
      await applyToModels(tx, inserted)
      const last = rows[rows.length - 1]!.number
      await tx
        .insert(syncStream)
        .values({ deviceId: who.deviceId, stream: batch.stream, lastNumber: last, lastHash })
        .onConflictDoUpdate({ target: [syncStream.deviceId, syncStream.stream], set: { lastNumber: last, lastHash, updatedAt: sql`now()` } })
    }
    if (flags.length > 0) await tx.insert(syncFlag).values(flags).onConflictDoNothing()
    // Read after the fold, so that a deletion that arrived with this batch counts.
    const deletedSystems = await deletedSystemsKnownTo(tx, who.userId, systemsNamed(batch))
    return { gap: false as const, acked: Math.max(acked, ...rows.map((r) => r.number)), results, chainBreaks, deletedSystems }
  })
}
