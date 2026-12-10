import { listAudit } from '../../../lib/manager/audit'

// GET /api/manager/audit: the audit records the devices uploaded. Roles: admin and manager (all), operator (own uploads).
// Query (all optional): from, to (ISO 8601; the record's own time), kind (for example tool_call_finished, login, secret_detected),
//   user, device, conversation, system, host, session, tool, outcome (ok, error, refused, approved, cancelled, timed_out),
//   sort (ts, received_at, kind, user, device; default ts), order (default desc), page, limit (1 to 200; default 50).
// Answer: {"v":1, "items":[{device:{id,name}, number (in the device's audit stream), seq (the record's own number), ts,
//   received_at, kind, user, conversation, system, host, session, tool, outcome, hash, withheld ("oversized" or "secret"
//   when the application sent a stub), rejected_rule (the intake refused the record), uploaded_by:{id,name}}], page, limit,
//   total, sort, order}. `outcome` is set for tool_call_finished and for the approval records. The content of a record is
//   in GET /api/manager/audit/<device>/<number>.
export default defineEventHandler((event) => manage(event, (scope) => listAudit(scope, getQuery(event))))
