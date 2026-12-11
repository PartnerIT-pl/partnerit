import { auditChains } from '../../../lib/manager/audit'

// GET /api/manager/audit/chains: the state of the hash chain of each device that uploaded audit records.
// Roles: admin and manager (all devices), operator (own devices).
// Query (all optional): broken (1: only devices whose chain has a break), sort (device, stored; default device), order
//   (default asc), page, limit (1 to 200; default 50).
// Answer: {"v":1, "items":[{device:{id,name}, owner:{id,name}, stored (highest stored number), continuous_to (the chain is
//   unbroken from 1 up to this number), intact, breaks:[{number, reason}] (the first 50, by number; reason is bad_start,
//   broken_link, device_changed, malformed_record or bad_hash: the record's own hash is not the one recomputed from its content), break_count, head (hash of the last record)}], page, limit, total, sort, order}.
//   A break does not stop the stream: the records after it are stored, and `continuous_to` stays below the first break.
export default defineEventHandler((event) => manage(event, (scope) => auditChains(scope, getQuery(event))))
