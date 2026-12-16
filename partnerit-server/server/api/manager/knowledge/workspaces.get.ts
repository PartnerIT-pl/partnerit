import { listWorkspaces } from '../../../lib/workspaces'

// GET /api/manager/knowledge/workspaces: the tree of workspaces, for the filter of the pages. Roles: admin, manager and operator (the
// whole tree for each: every signed-in person's device downloads it, and a workspace is a name and a place, not content).
// No parameters. Answer: {"v":1, "items":[{workspace_id, name, parent_id (the first live workspace above it, null: the top level),
//   path (the names from the top level down to this workspace, itself last), created_by, created_at}]} (live workspaces only, by path).
// The lists below take `workspace=<workspace_id>` (see each): the workspace and everything below it, deleted ones included.
export default defineEventHandler((event) => manage(event, (scope) => listWorkspaces(scope.db)))
