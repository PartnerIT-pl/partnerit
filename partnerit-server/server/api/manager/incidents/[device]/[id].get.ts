import { incidentDetail } from '../../../../lib/manager/incidents'

// GET /api/manager/incidents/<device id>/<incident id>: one incident with the history of its states.
// Roles: admin and manager (all), operator (own uploads). 404 when there is none (or it is not the operator's).
// Answer: {"v":1, incident (as one row of the list), history:[{number, kind ("incident" or "incident_state"), received_at,
//   state, by, at, rejected_rule}]} in the order the device made them: the record (state open), then every decision.
//   `by` and `at` are the person and the time of a decision as the application recorded them.
export default defineEventHandler((event) => manage(event, (scope) => incidentDetail(scope, pathParam(event, 'device'), pathParam(event, 'id'))))
