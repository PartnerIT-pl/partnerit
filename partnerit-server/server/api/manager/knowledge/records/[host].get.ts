import { recordDetail } from '../../../../lib/clusters'

// GET /api/manager/knowledge/records/<host id>: one cluster or cloud account (a `host_id` of the list above). Roles and visibility as the
// list: 404 for a record that does not exist, is a machine, or that the caller may not read.
// Answer: the item of the list, and `related`:[{host_id, kind, relation, evidence}] and `hidden_related` (how many related records the
// caller may not read). `relation` is the evidence of the design (never a name): `same` (the same fingerprint: one cluster, or one
// account), `ambiguous` (the same UID but no address and no certificate authority in common: perhaps a copy restored from a backup; nothing is
// merged and the person decides), `possible` (a record whose UID was never read agrees with another in address and authority together),
// `other_uid_same_address` (another UID at the same address: rebuilt, or the address belongs to another cluster now). `evidence` lists
// `fingerprint`, `address`, `authority`. The facts of a record are read through its systems: GET .../systems/<id>/facts?host=<host id>
// (filtered by the placement's scope), and its contexts and profiles through GET .../systems/<id>/access (entries with `binding`).
export default defineEventHandler((event) => manage(event, (scope) => recordDetail(scope, pathParam(event, 'host'), getQuery(event))))
