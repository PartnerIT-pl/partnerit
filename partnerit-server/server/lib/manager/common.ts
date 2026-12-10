// What the manager endpoints share: whose data the caller may see, and the names behind identifiers.
import { eq, inArray, type SQL } from 'drizzle-orm'
import type { PgColumn } from 'drizzle-orm/pg-core'
import type { Db } from '../db'
import { device, user } from '../../db/schema'

/** Managers and administrators see everything; an operator sees what they uploaded themselves. */
export interface Scope {
  db: Db
  userId: string
  all: boolean
}

/** The condition that limits a table to the caller's own uploads (none for a manager). */
export const own = (scope: Scope, column: PgColumn): SQL | undefined => (scope.all ? undefined : eq(column, scope.userId))

export interface Named {
  id: string
  name: string | null
}

/** `{id, name}` of users and devices, for the identifiers of a page of rows. A deleted user or device keeps its id and has no name. */
export async function namesOf(db: Db, userIds: Iterable<string | null>, deviceIds: Iterable<string | null>) {
  const users = [...new Set([...userIds].filter((id): id is string => !!id))]
  const devices = [...new Set([...deviceIds].filter((id): id is string => !!id))]
  const userRows = users.length ? await db.select({ id: user.id, name: user.name }).from(user).where(inArray(user.id, users)) : []
  const deviceRows = devices.length ? await db.select({ id: device.clientId, name: device.name }).from(device).where(inArray(device.clientId, devices)) : []
  const userName = new Map(userRows.map((r) => [r.id, r.name]))
  const deviceName = new Map(deviceRows.map((r) => [r.id, r.name]))
  return {
    user: (id: string | null): Named | null => (id ? { id, name: userName.get(id) ?? null } : null),
    device: (id: string | null): Named | null => (id ? { id, name: deviceName.get(id) ?? null } : null),
  }
}

export class NotFound extends Error {}
