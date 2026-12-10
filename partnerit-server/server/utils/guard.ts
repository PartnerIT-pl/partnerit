import type { H3Event } from 'h3'
import { ROLES, type Role } from '../lib/constants'
import type { App } from './app'

export interface Caller {
  id: string
  email: string
  name: string
  roles: Role[]
}

function rolesOf(value: unknown): Role[] {
  return String(value ?? '')
    .split(',')
    .map((role) => role.trim())
    .filter((role): role is Role => (ROLES as readonly string[]).includes(role))
}

/**
 * Role check for the administration routes, enforced here and not only in the pages. Requires a session of a user who
 * is not banned, has enrolled TOTP and holds one of `allowed`. Mutating requests must come from this server's own
 * origin (a second line of defence next to the same-site session cookie and the JSON body).
 */
export async function requireRole(event: H3Event, allowed: Role[]): Promise<Caller & { app: App }> {
  const app = await getApp()
  if (event.method !== 'GET' && event.method !== 'HEAD') {
    const origin = getRequestHeader(event, 'origin')
    if (origin && origin !== new URL(app.env.baseUrl).origin) throw createError({ statusCode: 403, statusMessage: 'forbidden', message: 'cross-origin request refused' })
  }
  const session = await app.auth.api.getSession({ headers: event.headers })
  if (!session) throw createError({ statusCode: 401, statusMessage: 'unauthorized', message: 'sign in first' })
  const user = session.user as typeof session.user & { role?: string; banned?: boolean; twoFactorEnabled?: boolean }
  const roles = rolesOf(user.role)
  if (user.banned || user.twoFactorEnabled !== true || !roles.some((role) => allowed.includes(role))) {
    throw createError({ statusCode: 403, statusMessage: 'forbidden', message: 'this action needs a different role' })
  }
  return { id: user.id, email: user.email, name: user.name, roles, app }
}
