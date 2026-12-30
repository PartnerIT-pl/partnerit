// Whose facts count as the record's: an item may name any host, so a fact is taken as current for others only when it was
// stated by the first reporter of the host or of the system it is read in (`record_owner`, see `applyOwners` in models/apply.ts).
import { sql, type SQL } from 'drizzle-orm'
import { alias, type AnyPgColumn } from 'drizzle-orm/pg-core'
import { kbAgentFact } from '../db/schema'

/** The condition "this user reported the host first, or the system the host is read in" (`systemId` null: the host alone). */
export const statedBy = (userId: AnyPgColumn, hostId: AnyPgColumn, systemId: string | null): SQL =>
  sql`exists (select 1 from record_owner o where ${userId} = o.user_id and ((o.kind = 'host' and o.record_id = ${hostId})${systemId === null ? sql`` : sql` or (o.kind = 'system' and o.record_id = ${systemId})`}))`

const later = alias(kbAgentFact, 'later_retraction')

/**
 * The condition "this row of kb_agent_fact is not taken back", for every reader that shows facts: it is no retraction itself, and the
 * first reporter of the host or of the system stated no later retraction of the same slot. Another user's retraction ends only
 * their own row. A row of `readerId` (null: a manager, who reads everybody's) stays for its reader whatever another user took back.
 */
export const stands = (systemId: string | null, readerId: string | null): SQL => {
  const t = kbAgentFact
  const ended = sql`exists (select 1 from ${kbAgentFact} ${sql.raw('later_retraction')} where ${later.hostId} = ${t.hostId} and ${later.systemId} = ${t.systemId} and ${later.key} = ${t.key} and ${later.person} = ${t.person}
    and ${later.retracted} and (${later.recordedAt}, ${later.itemId}) > (${t.recordedAt}, ${t.itemId}) and ${statedBy(later.userId, later.hostId, systemId)})`
  return sql`(not ${t.retracted} and (${readerId === null ? sql`false` : sql`${t.userId} = ${readerId}`} or not ${ended}))`
}
