import { listDownloads } from '../../../lib/registry'

// GET /api/manager/knowledge/downloads: the downloads of systems' descriptions by devices (an attach of a host to a
// system made on another station). Roles: admin and manager (all), operator (their own).
// Query (all optional): system, device, order (default desc), page, limit (1 to 200).
// Answer: {"v":1, "items":[{at, user:{id,name}, device:{id,name}, system_id, system_name}], page, limit, total, sort, order}.
export default defineEventHandler((event) => manage(event, (scope) => listDownloads(scope, getQuery(event))))
