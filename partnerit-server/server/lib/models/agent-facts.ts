// Folds the change kind `agent_fact_added` of the `kb` stream (the application's kb_fact, crates/kb/src/changes.rs) into
// kb_agent_fact: one row per (host, system, key, person, user), the latest (recorded_at, item id) wins. The person's own facts
// (author `user:<label>`) have a slot of their own, as in the application (crates/kb/src/model.rs `fact_slot`), so an agent's
// fact of the same key never replaces the person's, and the person's wins on the read side. The sender is part of the key:
// the server knows who sent an item (its device is bound to one user), the payload does not decide it, so no statement of
// one user can replace, take over or hide another user's row; a row is replaced only by a later statement of the same user.
// What makes a fact the person's is the sender too: the author must be `user:<the sender's account id>`, as the window writes it.
// A reader that wants one value per slot (the download of a system, the manager's lists) takes the latest of the users' rows.
// A fact with `retracted` was taken back by an agent (kb_retract): it is folded by the same rule, without a value, so the later of
// a value and a retraction holds, and it ends only the statements of its own sender's row. An agent never takes a person's fact back.
// A fact of the family `access.*` is checked as the application checks it (models/access.ts) and ignored when it is not valid. Both the intake and the rebuild
// use it, and nothing in a write depends on the rows already stored, so the order of arrival does not matter.
// The payload comes from a client: a field of the wrong type or length refuses the fact, and no value is ever logged.
import { kbAgentFact } from '../../db/schema'
import type { Conn } from './apply'
import { authorOf, checkAccessFact, isAccessKey, isPersonAuthor } from './access'
import { greater, pick } from './registry'
import { clip, factValue, isRecord, whenBy, type ModelItem } from './util'

const CHANNEL = /^[a-z][a-z0-9-]{0,31}$/
const SUBJECT = /^[a-z][a-z_]{0,31}$/
/** The longest JSON text of a value that is stored (the application cuts a value to a line of text; this is the server's own bound). */
const VALUE_MAX = 8000

type Row = typeof kbAgentFact.$inferInsert

/** The row of one `agent_fact_added` item, or null when the fact is not valid (it is then ignored, as the other folds do). */
export function agentFactRow(item: ModelItem, p: Record<string, unknown>, systemId: string, seen: Date): Row | null {
  const fact = isRecord(p.fact) ? p.fact : null
  if (!fact) return null
  const factId = clip(fact.id) ?? clip(p.fact_id)
  const hostId = clip(fact.host_id) ?? clip(p.host_id)
  const key = clip(fact.key, 500)
  const basis = clip(fact.basis, Infinity)
  const author = clip(fact.author, 200)
  const channel = typeof fact.protocol === 'string' && CHANNEL.test(fact.protocol) ? fact.protocol : null
  if (!factId || !hostId || !key || !basis || !author || !channel) return null
  // The person's own fact: the window writes it with the author `user:<the account's id>` (the id of the ticket the core is
  // signed in with), and the server knows the account that sent the item. An author that names another label is the claim of
  // a payload, not of the person, and the fact is kept as an agent's.
  const person = isPersonAuthor(author) && author === `user:${item.userId}`
  const retracted = fact.retracted === true
  if (retracted && isPersonAuthor(author)) return null
  let value: unknown = retracted ? null : factValue(fact.value)
  if (value === undefined) return null
  if (isAccessKey(key) && !retracted) {
    value = checkAccessFact(key, value, person ? 'person' : 'agent')
    if (value === null) return null
  }
  const json = JSON.stringify(value)
  if (json === undefined || json.length > VALUE_MAX) return null
  return {
    person, retracted, hostId, systemId, key, factId, itemId: item.id, deviceId: item.deviceId, userId: item.userId,
    subject: typeof fact.subject === 'string' && SUBJECT.test(fact.subject) ? fact.subject : null,
    value: { v: value }, basis, channel, session: clip(fact.session, 64), author: authorOf(author, item.userId) ?? author, recordedAt: whenBy(fact.recorded_at, item) ?? seen,
  }
}

const later = (a: Row, b: Row) => a.recordedAt! > b.recordedAt! || (a.recordedAt!.getTime() === b.recordedAt!.getTime() && a.itemId > b.itemId)

/** Writes the rows; per (host, system, key, person, user) the later (recorded_at, item id) wins, whatever the order of the writes. */
export async function upsertAgentFacts(conn: Conn, rows: Row[]): Promise<void> {
  // An upsert may not touch a row twice, so the writes of one key are reduced to the latest first.
  const latest = new Map<string, Row>()
  for (const row of rows) {
    const k = `${row.hostId}\u0000${row.systemId}\u0000${row.key}\u0000${row.person ? 1 : 0}\u0000${row.userId}`
    const known = latest.get(k)
    if (!known || later(row, known)) latest.set(k, row)
  }
  const t = kbAgentFact
  const wins = greater(['recorded_at', 'item_id'], [t.recordedAt, t.itemId])
  const all = [...latest.values()]
  for (let i = 0; i < all.length; i += 200) {
    await conn
      .insert(kbAgentFact)
      .values(all.slice(i, i + 200))
      .onConflictDoUpdate({
        target: [t.hostId, t.systemId, t.key, t.person, t.userId],
        set: {
          factId: pick(wins, 'fact_id', t.factId),
          deviceId: pick(wins, 'device_id', t.deviceId),
          userId: pick(wins, 'user_id', t.userId),
          subject: pick(wins, 'subject', t.subject),
          value: pick(wins, 'value', t.value),
          basis: pick(wins, 'basis', t.basis),
          channel: pick(wins, 'channel', t.channel),
          session: pick(wins, 'session', t.session),
          author: pick(wins, 'author', t.author),
          retracted: pick(wins, 'retracted', t.retracted),
          recordedAt: pick(wins, 'recorded_at', t.recordedAt),
          itemId: pick(wins, 'item_id', t.itemId),
        },
      })
  }
}
