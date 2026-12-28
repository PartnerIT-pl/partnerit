import { incidentDetail } from '../../../../lib/manager/incidents'

// GET /api/manager/incidents/<device id>/<incident id>: one incident with the history of its states.
// Roles: admin and manager (all), operator (own uploads). 404 when there is none (or it is not the operator's).
// Answer: {"v":1, incident (as one row of the list), history:[{number, kind ("incident" or "incident_state"), received_at,
//   state, by, at, rejected_rule}]} in the order the device made them: the record (state open), then every decision.
//   `incident` also carries `excerpt`: {text, marker:{start,end}, first_line (1-based, or null), cut_start, cut_end} or null, and
//   `excerpt_missing`: why there is none (no_range, not_checked, nothing_read, unreliable, too_many, other, or a value of a later version), null when there is one or
//   the application sent no reason. `text` is the lines around the detection with the secret replaced by its marker; `marker` is in UTF-16 code units
//   (`text.slice(start, end)`). The secret itself never reaches the server.
//   `sent_with_consent`: {by, at} when a person allowed a message that had been blocked and it was then sent to the model, else null.
//   `by` and `at` are the person and the time of a decision as the application recorded them.
export default defineEventHandler((event) => manage(event, (scope) => incidentDetail(scope, pathParam(event, 'device'), pathParam(event, 'id'))))
