import { listIssues } from '../../../lib/manager/issues'

// GET /api/manager/issues: the issues of every Beads database that the devices uploaded (events folded; a full export
// replaces what the events said). Roles: admin and manager (all), operator (own uploads).
// Query (all optional): workspace (a workspace id: the issues of the databases of its systems, sub-workspaces included; issues of an area or the general database are left out), system (the system id of the database), database (`system:<uuid>`, `area:<id>` or `general`), device,
//   status, priority (0 to 9), assignee, type, label, q (part of the title, any case), include_deleted (1),
//   updated_from, updated_to (ISO 8601; a date alone as `updated_to` includes that whole day, UTC), sort (updated_at, created_at, closed_at, priority, status, title, assignee, id;
//   default updated_at), order (default desc), page, limit (1 to 200; default 50).
// Answer: {"v":1, "items":[{device:{id,name}, database_id, system_id (null for an area or the general database), system_name (the registry's name of the system; null when unknown or
//   not readable by the caller), system_name_hidden (true in the latter case), prefix,
//   issue_id, title, status, priority, type, assignee, labels:[...], created_by, created_at, updated_at, closed_at, deleted,
//   uploaded_by:{id,name}}], page, limit, total, sort, order}. Two devices that hold a copy of the same database give two rows.
export default defineEventHandler((event) => manage(event, (scope) => listIssues(scope, getQuery(event))))
