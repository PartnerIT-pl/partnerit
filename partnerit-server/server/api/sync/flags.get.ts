import { listFlags } from '../../lib/manager/flags'

// GET /api/sync/flags: what the intake noticed while the devices uploaded: conflicts (a repeat that differs from the stored
// item), breaks in an audit chain and payloads refused as a suspected secret, newest first.
// Roles: admin and manager (all flags), operator (flags raised by their own uploads).
// Query (all optional): kind (conflict, chain_break, secret_suspected), device (device id), order (default desc: newest
//   first), page, limit (1 to 500; default 100).
// Answer: {"v":1, "items":[{id, kind, device:{id,name}, user:{id,name}, stream, number, detail, created_at}], page, limit, total,
//   sort, order}. A deleted user or device keeps its id and has no name. Errors have the shape of the manager API.
export default defineEventHandler((event) => manage(event, (scope) => listFlags(scope, getQuery(event))))
