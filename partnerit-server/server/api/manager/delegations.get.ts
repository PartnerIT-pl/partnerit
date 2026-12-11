import { listDelegations } from '../../lib/manager/delegations'

// GET /api/manager/delegations: the delegated sign-ins ("device_delegated" events of the server): a signed-in core asked for a
// one-time code for another core of the same user. Roles: admin and manager (all), operator (the delegations of their own user).
// It is a list of its own, not part of GET /api/manager/audit: the audit records are the hash-chained streams the devices
// upload, and the server writes no record into a device's chain.
// Query (all optional): device (the core that issued or received the code), from_device, to_device, user (the user's id),
//   state (redeemed: the target exchanged the code; unredeemed: it did not, yet or at all), from, to (ISO 8601; the time the
//   code was issued; a date alone as `to` includes that whole day, UTC), sort (created_at, redeemed_at; default created_at),
//   order (default desc), page, limit (1 to 200; default 50).
// Answer: {"v":1, "items":[{id, kind ("device_delegated"), from:{id,name,host,account} (the issuing core), to:{id,name,host,account}
//   (the target core), user:{id,name}, created_at, redeemed_at (null until the target redeemed the code)}], page, limit, total,
//   sort, order}. A device or a user that is gone keeps its id with name null.
export default defineEventHandler((event) => manage(event, (scope) => listDelegations(scope, getQuery(event))))
