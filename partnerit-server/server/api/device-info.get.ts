import { eq } from 'drizzle-orm'
import { verifyOAuthQueryParams } from '@better-auth/oauth-provider'
import { device } from '../db/schema'
import { loginCode } from '../lib/login-code'

// What the login page shows while an authorization is pending: which device asks, and when it registered. Only the
// signed query that the authorization endpoint produced is accepted, so ids cannot be probed. `code` is the request's short
// code (server/lib/login-code.ts), which the application that asked can show too.
export default defineEventHandler(async (event) => {
  const { auth, db } = await getApp()
  const signed = String(getQuery(event).oauth_query ?? '')
  if (!signed || !(await verifyOAuthQueryParams(signed, (await auth.$context).secret))) throw createError({ statusCode: 400, statusMessage: 'invalid query' })
  const clientId = new URLSearchParams(signed).get('client_id')
  const [row] = clientId ? await db.select({ name: device.name, registeredAt: device.createdAt, lastLogin: device.firstSeenAt }).from(device).where(eq(device.clientId, clientId)) : []
  if (!row) throw createError({ statusCode: 404, statusMessage: 'not found' })
  return { name: row.name, registeredAt: row.registeredAt.toISOString(), enrolled: row.lastLogin !== null, code: await loginCode(signed) }
})
