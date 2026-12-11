import type { H3Event } from 'h3'
import type { Scope } from '../lib/manager/common'
import { refusalOf, type RefusalBody } from '../lib/manager/refusal'
import { ParamError } from '../lib/manager/params'

/**
 * Runs a handler of the manager API and answers its refusals in the one error shape of the whole API (the sync API's):
 * a JSON body `{v: 1, error: <code>, message: <short English text>}` with the status set (and `param`, `details` when the
 * refusal names a parameter; see server/lib/manager/refusal.ts). The pages read `message` and
 * the status (useApi, useAction); the application reads `error` and `message`. A refusal thrown with `createError`
 * (role check, an administrator handler shared with the manager API) is turned into the same shape; a 5xx is left to
 * Nitro, which hides its text.
 */
export async function shaped<T>(event: H3Event, run: () => Promise<T>): Promise<T | RefusalBody> {
  try {
    return await run()
  } catch (error) {
    const refusal = refusalOf(error)
    if (!refusal) throw error
    setResponseStatus(event, refusal.status)
    return refusal.body
  }
}

/**
 * Runs a read of the manager API for a signed-in user. Roles: `admin` and `manager` see everything, `operator` sees only
 * what the devices of that user uploaded; everybody else is refused by `requireRole` (401, 403). A bad parameter is a 400
 * and a missing record a 404; every refusal has the shape described at `shaped`.
 */
export function manage<T>(event: H3Event, run: (scope: Scope) => Promise<T>) {
  return shaped(event, async () => {
    const caller = await requireRole(event, ['admin', 'manager', 'operator'])
    const scope: Scope = { db: caller.app.db, userId: caller.id, all: caller.roles.some((role) => role === 'admin' || role === 'manager') }
    return run(scope)
  })
}

/** A path parameter, decoded (identifiers such as `system:<uuid>` arrive percent-encoded). */
export const pathParam = (event: H3Event, name: string): string => getRouterParam(event, name, { decode: true }) ?? ''

/** A path parameter that is a whole number, or a ParamError. */
export function pathNumber(event: H3Event, name: string): number {
  const text = pathParam(event, name)
  const value = Number(text)
  if (!/^\d+$/.test(text) || !Number.isSafeInteger(value)) throw new ParamError(`${name} must be a whole number`, 'not_whole_number', name)
  return value
}
