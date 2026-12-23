import { listRecords } from '../../../../lib/clusters'

// GET /api/manager/knowledge/records: the Kubernetes clusters and cloud accounts the applications upload (records of the `registry`
// stream whose kind is not `host`). Roles: admin and manager (all), operator (the records they uploaded facts about or last saw, and
// those placed in a system they may read: the rule for host records).
// Query (all optional): kind (`cluster` or `cloud_account`; both by default), provider (`aws`, `azure`, `gcp`), q (part of the label, an
//   address or the id), system (the id of a system: the records placed in it now), sort (last_seen_at, first_seen_at, name; default
//   last_seen_at), order (default desc), page, limit (1 to 200).
// Answer: {"v":1, "items":[{host_id, kind, provider, label (the given name or the machine name: a label a person chose, never evidence),
//   machine_name, given_name, identity ("confirmed", or "not_confirmed" when the UID of a cluster or the id of an account was never read),
//   about:{version, distribution, namespaces (their number), account, partition, alias, eks:{account, cluster, region, record:{host_id,
//   label}|null}|null} (what the facts say the record is, null where not read; an operator's own uploads; `eks.record` only when readable),
//   addresses, fingerprints:[{kind: "k8s-cluster"|"cloud-account", algorithm, value}], authorities (certificate authorities a cluster was
//   seen with; a hint),
//   production:{record: "suggested"|"confirmed"|null, confirmed}, placements:[{system_id, name, prefix, scope:{namespaces, regions, tags, resource_groups},
//   mark, production}] (only the systems the caller may read, in the order the placements were made; an empty scope is the whole record),
//   hidden_placements (how many more systems hold the record that the caller may not read), first_seen_at, last_seen_at, last_seen_by}],
//   page, limit, total, sort, order}. Only a confirmed mark counts as production; a suggestion has no effect.
export default defineEventHandler((event) => manage(event, (scope) => listRecords(scope, getQuery(event))))
