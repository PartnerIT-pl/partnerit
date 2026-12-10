import { auditRecordDetail } from '../../../../lib/manager/audit'

// GET /api/manager/audit/<device id>/<number>: one record, by its number in the device's audit stream.
// Roles: admin and manager (all), operator (own uploads). 400 when the number is not a whole number, 404 when there is none.
// Answer: {"v":1, record (as one row of the list), payload (the record as the application stored it: v, seq, prev, ts, device,
//   user, conversation, system, host, session, kind, data, hash; `data` is redacted by the application; null for a record the
//   intake refused), chain_break (null, or {reason} when this record's `prev` did not match the chain)}.
export default defineEventHandler((event) => manage(event, (scope) => auditRecordDetail(scope, pathParam(event, 'device'), pathNumber(event, 'number'))))
