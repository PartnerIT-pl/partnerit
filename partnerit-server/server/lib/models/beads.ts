// Beads model: the issues of one database of one device, folded from the `beads` stream (the application's
// crates/feed/src/beads.rs). Plain TypeScript; the storage is in apply.ts.
//
// Items (all carry database_id, seq): kind "event" has ts, op, issue_id, actor and `record` (what `bd events tail`
// printed; `record.issue` is the issue as it was after the change). After a lost continuity the application sends a
// full export: "snapshot" (part 1), "snapshot_part" (2 and on), each with export_id, part, issues[], and last
// "snapshot_end" with export_id, parts, issue_count, resume{seq}. A reader replaces its copy only when it has seen the
// end of the same export_id with every part; parts without their end are ignored.
//
// Rules:
//  - an event at or below the position of the copy (`lastSeq`) is ignored (a stale repeat);
//  - an event merges the fields of `record.issue` into the issue; `delete` marks it deleted; a later event revives it;
//  - a complete export replaces every issue of the database and sets the position to `resume.seq`;
//  - an issue body that the application withheld ({id, withheld}) leaves the identity and no fields.
import { canonicalId, clip, int, int4, isRecord, when } from './util'

export interface IssueState {
  issueId: string
  title: string | null
  status: string | null
  priority: number | null
  issueType: string | null
  assignee: string | null
  labels: string[]
  createdBy: string | null
  createdAt: Date | null
  updatedAt: Date | null
  closedAt: Date | null
  deleted: boolean
  lastSeq: number | null
}

export interface DatabaseState {
  lastSeq: number | null
  lastExportId: string | null
  issues: Map<string, IssueState>
  /** Every stored issue of the database is to be replaced by `issues` (a complete export was applied). */
  replaced: boolean
  touched: Set<string>
}

export const newIssue = (issueId: string): IssueState => ({
  issueId, title: null, status: null, priority: null, issueType: null, assignee: null, labels: [], createdBy: null,
  createdAt: null, updatedAt: null, closedAt: null, deleted: false, lastSeq: null,
})

/** The fields a raw issue object (a journal record's `issue`, or a line of a full export) carries; absent ones stay absent. */
export function readIssue(raw: unknown): Partial<Omit<IssueState, 'issueId' | 'deleted' | 'lastSeq'>> {
  if (!isRecord(raw)) return {}
  const out: Partial<Omit<IssueState, 'issueId' | 'deleted' | 'lastSeq'>> = {}
  if ('title' in raw) out.title = clip(raw.title, 1000)
  if ('status' in raw) out.status = clip(raw.status, 32)
  if ('priority' in raw) out.priority = int4(raw.priority)
  if ('issue_type' in raw) out.issueType = clip(raw.issue_type, 32)
  if ('assignee' in raw) out.assignee = clip(raw.assignee)
  if ('labels' in raw) out.labels = Array.isArray(raw.labels) ? raw.labels.map((l) => clip(l, 100)).filter((l): l is string => l !== null).slice(0, 50) : []
  if ('created_by' in raw) out.createdBy = clip(raw.created_by)
  if ('created_at' in raw) out.createdAt = when(raw.created_at)
  if ('updated_at' in raw) out.updatedAt = when(raw.updated_at)
  if ('closed_at' in raw) out.closedAt = when(raw.closed_at)
  return out
}

export interface BeadsEvent {
  seq: number | null
  ts: string | null
  op: string | null
  issueId: string | null
  record: unknown
}

export function eventOf(payload: Record<string, unknown>): BeadsEvent {
  return { seq: int(payload.seq), ts: typeof payload.ts === 'string' ? payload.ts : null, op: clip(payload.op, 32), issueId: clip(payload.issue_id), record: payload.record }
}

/** Applies one journal event. */
export function applyEvent(db: DatabaseState, ev: BeadsEvent): void {
  if (!ev.issueId) return
  if (ev.seq !== null && db.lastSeq !== null && ev.seq <= db.lastSeq) return
  const issue = db.issues.get(ev.issueId) ?? newIssue(ev.issueId)
  const record = isRecord(ev.record) ? ev.record : {}
  Object.assign(issue, readIssue(record.issue))
  if (ev.op === 'delete') issue.deleted = true
  else {
    issue.deleted = false
    if (!isRecord(record.issue) || !('updated_at' in record.issue)) issue.updatedAt = when(ev.ts) ?? issue.updatedAt
  }
  if (ev.seq !== null) issue.lastSeq = ev.seq
  db.issues.set(ev.issueId, issue)
  db.touched.add(ev.issueId)
  if (ev.seq !== null) db.lastSeq = ev.seq
}

/** Replaces the copy by the issues of a complete export taken at journal position `resumeSeq`. */
export function applyExport(db: DatabaseState, exportId: string | null, lines: unknown[], resumeSeq: number | null): void {
  db.issues = new Map()
  db.replaced = true
  db.touched = new Set()
  for (const raw of lines) {
    const id = isRecord(raw) ? clip(raw.id) : null
    if (!id) continue
    const issue = { ...newIssue(id), ...readIssue(raw), lastSeq: resumeSeq }
    db.issues.set(id, issue)
  }
  db.lastSeq = resumeSeq ?? 0
  db.lastExportId = exportId
}

/** The parts of an export as `snapshot_end` describes it: every part 1..parts present once, or null. */
export function completeExport(parts: Array<{ part: number | null; issues: unknown }>, expectedParts: number | null): unknown[] | null {
  if (expectedParts === null || expectedParts < 1) return null
  const byPart = new Map<number, unknown[]>()
  for (const entry of parts) {
    if (entry.part === null || !Array.isArray(entry.issues)) continue
    byPart.set(entry.part, entry.issues)
  }
  const lines: unknown[] = []
  for (let part = 1; part <= expectedParts; part++) {
    const issues = byPart.get(part)
    if (!issues) return null
    lines.push(...issues)
  }
  return lines
}

/** The system a database belongs to (`system:<uuid>`), or null for an area database and the general one. */
export const systemOf = (databaseId: string): string | null => (databaseId.startsWith('system:') ? canonicalId(databaseId.slice('system:'.length)) || null : null)
