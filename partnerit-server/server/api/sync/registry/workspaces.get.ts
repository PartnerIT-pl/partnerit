import { downloadWorkspaces } from '../../../lib/workspaces'

// GET /api/sync/registry/workspaces: the workspaces of the organisation, for a core that merges them (the application's
// refresh pass asks this first, then the systems). Any user with a registered device (a bearer access token, the same check and
// the same per-device rate limit as the other sync routes). No parameters; the list is the whole tree (a few hundred rows), cut
// at 5000 workspaces, 5000 deleted ones and 20000 systems, and `truncated` says so.
// Answer: {"v":1,
//   workspaces:[{workspace_id, name, parent_id (null: the top level), name_at, parent_at (when each field was last set, RFC 3339), created_at, created_by}]
//     (the live workspaces whose creation the server has; a workspace with a tombstone is not here),
//   deleted:[{workspace_id, moved_to (null: "No workspace"), deleted_at}] (the earliest deletion of each),
//   systems:[{system_id, workspace_id (null: the person took the system out of every workspace), at}] (the systems somebody set; the value is as
//     written, also when that workspace has been deleted since: the reader resolves it through `deleted`),
//   truncated}. Workspaces of host records that are in no system are not here: host identifiers belong to one core.
export default defineEventHandler(async (event) => {
  const who = await requireDevice(event)
  if ('answer' in who) return who.answer
  return downloadWorkspaces(who.app.db)
})
