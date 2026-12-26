import { listAudit } from '../../../lib/manager/audit'

// GET /api/manager/audit: the audit records the devices uploaded. Roles: admin and manager (all), operator (own uploads).
// Query (all optional): from, to (ISO 8601; the record's own time; a date alone as `to` includes that whole day, UTC), kind (for example tool_call_finished, login, secret_detected),
//   user, device, conversation, system, host, server, session, tool, outcome (ok, error, refused, pending, approved, cancelled, timed_out),
//   workspace (a workspace id of GET /api/manager/knowledge/workspaces: the records of its systems, of its host records and of conversations started in it, sub-workspaces included;
//   an id the server does not know selects nothing; a record without a system, host or conversation of the workspace is left out),
//   sort (ts, received_at, kind, user, device; default ts), order (default desc), page, limit (1 to 200; default 50).
// Answer: {"v":1, "items":[{device:{id,name}, number (in the device's audit stream), seq (the record's own number), ts,
//   received_at, kind, user, conversation, system, system_name, host, host_name, server (the address of the server the record is about, `host` or `host:port`, from `data.context.server`; null for records written before it existed), session, tool, outcome, hash, withheld ("oversized" or "secret"
//   when the application sent a stub), rejected_rule (the intake refused the record), uploaded_by:{id,name}}], page, limit,
//   total, sort, order}. `system_name_hidden` is true when the caller may not read the system of the row (its name is then null).
//   `system_name` and `host_name` are the registry's names of the system and the host the row refers to; null
//   when the registry has none or the caller may not read it (an operator reads the names of the systems they created or uploaded
//   knowledge about, and of hosts they uploaded facts about or that are placed in such a system). `to` given as a date alone
//   (2026-12-01) includes that whole day (UTC). `outcome` is set for tool_call_finished, for the approval records and for every kind whose name says it (refused, blocked, failed, crashed, timeout, cancelled, timed_out). The content of a record is
//   in GET /api/manager/audit/<device>/<number>.
export default defineEventHandler((event) => manage(event, (scope) => listAudit(scope, getQuery(event))))
