// Whose facts count as the record's: an item may name any host, so a fact is taken as current for others only when it was
// stated by the first reporter of the host or of the system it is read in (`record_owner`, see `applyOwners` in models/apply.ts).
import { sql, type SQL } from 'drizzle-orm'
import type { AnyPgColumn } from 'drizzle-orm/pg-core'

/** The condition "this user reported the host first, or the system the host is read in" (`systemId` null: the host alone). */
export const statedBy = (userId: AnyPgColumn, hostId: AnyPgColumn, systemId: string | null): SQL =>
  sql`exists (select 1 from record_owner o where ${userId} = o.user_id and ((o.kind = 'host' and o.record_id = ${hostId})${systemId === null ? sql`` : sql` or (o.kind = 'system' and o.record_id = ${systemId})`}))`
