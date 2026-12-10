import type { H3Event } from 'h3'
import type { Scope } from '../lib/manager/common'
import { NotFound } from '../lib/manager/common'
import { ParamError } from '../lib/manager/params'

/**
 * Runs a read of the manager API for a signed-in user. Roles: `admin` and `manager` see everything, `operator` sees only
 * what the devices of that user uploaded; everybody else is refused by `requireRole` (401, 403). A bad parameter is a 400
 * and a missing record a 404, both with a short English message in `message` and a code in `data.error`.
 */
export async function manage<T>(event: H3Event, run: (scope: Scope) => Promise<T>): Promise<T> {
  const caller = await requireRole(event, ['admin', 'manager', 'operator'])
  const scope: Scope = { db: caller.app.db, userId: caller.id, all: caller.roles.some((role) => role === 'admin' || role === 'manager') }
  try {
    return await run(scope)
  } catch (error) {
    if (error instanceof ParamError) throw createError({ statusCode: 400, statusMessage: 'invalid request', message: error.message, data: { v: 1, error: 'invalid_request' } })
    if (error instanceof NotFound) throw createError({ statusCode: 404, statusMessage: 'not found', message: error.message, data: { v: 1, error: 'not_found' } })
    throw error
  }
}

/** A path parameter, decoded (identifiers such as `system:<uuid>` arrive percent-encoded). */
export const pathParam = (event: H3Event, name: string): string => getRouterParam(event, name, { decode: true }) ?? ''

/** A path parameter that is a whole number, or a ParamError. */
export function pathNumber(event: H3Event, name: string): number {
  const text = pathParam(event, name)
  const value = Number(text)
  if (!/^\d+$/.test(text) || !Number.isSafeInteger(value)) throw new ParamError(`${name} must be a whole number`)
  return value
}
