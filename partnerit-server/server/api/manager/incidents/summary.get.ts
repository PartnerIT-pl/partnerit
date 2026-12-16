import { incidentSummary } from '../../../lib/manager/incidents'

// GET /api/manager/incidents/summary: counts of incidents for a period. Roles: admin and manager (all), operator (own uploads).
// Query (all optional): from, to (ISO 8601, by the time of detection; none means all time), and the filters of the list
//   (state, rule, route, user, device, conversation, system, host, workspace, reached_model, reached_host, reached_disk).
// Answer: {"v":1, from, to, total, occurrences (the sum over the incidents), by_state, by_rule, by_route, by_user, by_system},
//   each by_* an array of {key, count} (key null where the field is empty), largest first, at most 100 entries.
//   by_state uses the states of the list (open, confirmed, dismissed, rejected).
export default defineEventHandler((event) => manage(event, (scope) => incidentSummary(scope, getQuery(event))))
