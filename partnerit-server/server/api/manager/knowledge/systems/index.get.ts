import { listSystems } from '../../../../lib/manager/knowledge'

// GET /api/manager/knowledge/systems: the systems the knowledge-base stream has facts or documents about.
// Roles: admin and manager (all), operator (systems they uploaded about, counts of their own uploads).
// Query (all optional): q (part of the system id), workspace (a workspace id: its systems, sub-workspaces included; an unknown id selects nothing), sort (last_seen_at, first_seen_at, system_id; default last_seen_at),
//   order (default desc), page, limit (1 to 200; default 50).
// Answer: {"v":1, "items":[{system_id, name, prefix, areas (the system groups, a list), collision (the prefix is used by another system; from the registry stream, false when the
//   registry has no such system), unassigned (true for the id 00000000-0000-0000-0000-000000000000, which the application
//   uses for hosts without a system and for areas), workspace (the workspace the system is shown in, null for none), first_seen_at, last_seen_at, hosts (machines), records (clusters and cloud accounts), current_facts, documents, notes}],
//   page, limit, total, sort, order}. Older applications upload no registry: their systems have no name, and a page shows the id.
export default defineEventHandler((event) => manage(event, (scope) => listSystems(scope, getQuery(event))))
