import { parseRoles } from '../../../../lib/accounts'

// Changes the roles of a user. Existing access tokens keep their roles until they expire; the next refresh carries the new ones.
export default defineEventHandler(async (event) => {
  const caller = await requireRole(event, ['admin'])
  const id = getRouterParam(event, 'id') as string
  const roles = parseRoles((await readBody<{ roles?: string[] }>(event))?.roles)
  if (!roles) throw createError({ statusCode: 400, statusMessage: 'invalid roles' })
  if (id === caller.id && !roles.includes('admin')) throw createError({ statusCode: 400, statusMessage: 'an administrator cannot remove their own admin role' })
  await caller.app.auth.api.setRole({ headers: event.headers, body: { userId: id, role: roles as never } })
  return { id, roles }
})
