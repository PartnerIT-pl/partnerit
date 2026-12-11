import { listWindowKeys } from '../../../../lib/window-keys'

// The window keys registered for a user: first login (time and core), last use, revocation.
export default defineEventHandler((event) => shaped(event, async () => {
  const caller = await requireRole(event, ['admin', 'manager'])
  const id = getRouterParam(event, 'id') as string
  return { items: await listWindowKeys(caller.app.db, id) }
}))
