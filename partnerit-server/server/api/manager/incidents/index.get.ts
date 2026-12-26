import { listIncidents } from '../../../lib/manager/incidents'

// GET /api/manager/incidents: one row per incident with its latest state. Roles: admin and manager (all), operator (own uploads).
// Query (all optional): state (open, confirmed, dismissed, rejected), rule, route, user, device, conversation, system, host, workspace (as for GET /api/manager/audit),
//   from, to (ISO 8601; the time the secret was detected; a date alone as `to` includes that whole day, UTC), reached_model, reached_host, reached_disk (yes, no, unknown),
//   sort (detected_at, received_at, state, rule, route, user; default detected_at), order (asc, desc; default desc),
//   page (from 1), limit (1 to 200; default 50). Unknown parameters and bad values: 400.
// Answer: {"v":1, "items":[{device:{id,name}, incident_id, uploaded_by:{id,name}, state, rejected_rule, detected_at,
//   received_at, route, rule, secret_type, user, conversation, system, system_name, host, host_name, session, origin:{kind,tool}, occurrences,
//   reached:{model,host,disk}, format, agent_tool, command, subject:{kind:"file"|"command", text}|null, has_excerpt, decided_by, decided_at}], "page", "limit", "total", "sort", "order"}.
//   `format` is the application's offline check of the secret's format (valid, invalid, expired, unknown; null from versions without it).
//   `agent_tool` (the agent's tool that read or wrote the text), `subject` (the file or the command it was about) and
//   `has_excerpt` are the context the application sends since 2026-12-17; null/null/false for older incidents. The excerpt itself is only in the detail.
//   `command` says what became of an agent's command that held the secret, when the incident was recorded: `ran`, `held` (it waited for
//   approval; a later decision does not change it) or `refused`. Null for every other incident and from versions without it.
//   `state` is `rejected` for an incident item the intake refused (then `rejected_rule` names the rule and the other fields
//   are empty). An incident holds no secret and no part of it; `user`, `system` and `host` are the application's own references; `system_name` and
//   `host_name` are the registry's names for them (`system_name_hidden` is true when the caller may not read the system) (null when unknown or when the caller may not read them: an operator reads the
//   names of systems they created or uploaded knowledge about and of hosts they uploaded facts about).
export default defineEventHandler((event) => manage(event, (scope) => listIncidents(scope, getQuery(event))))
