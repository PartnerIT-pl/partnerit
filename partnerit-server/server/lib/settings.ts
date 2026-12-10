import { eq } from 'drizzle-orm'
import type { Db } from './db'
import { oauthResource } from '../db/schema'
import { DEFAULT_TICKET_SECONDS, MAX_TICKET_SECONDS, MIN_TICKET_SECONDS, RESOURCE_ID } from './constants'

// The ticket lifetime lives where the OAuth provider reads it when it issues a token: `access_token_ttl` of the
// resource row. A change therefore applies to tokens issued afterwards and needs no restart.

export function validTicketSeconds(value: unknown): value is number {
  return Number.isInteger(value) && (value as number) >= MIN_TICKET_SECONDS && (value as number) <= MAX_TICKET_SECONDS
}

export async function getTicketSeconds(db: Db): Promise<number> {
  const [row] = await db.select({ ttl: oauthResource.accessTokenTtl }).from(oauthResource).where(eq(oauthResource.identifier, RESOURCE_ID))
  return row?.ttl ?? DEFAULT_TICKET_SECONDS
}

export async function setTicketSeconds(db: Db, seconds: number): Promise<void> {
  await db.update(oauthResource).set({ accessTokenTtl: seconds, updatedAt: new Date() }).where(eq(oauthResource.identifier, RESOURCE_ID))
}
