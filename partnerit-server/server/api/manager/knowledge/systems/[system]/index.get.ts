import { systemDetail } from '../../../../../lib/manager/knowledge'

// GET /api/manager/knowledge/systems/<system id>: one system with its hosts, the first page of its current facts and its documents.
// Roles: admin and manager (all), operator (own uploads). 404 when there is none.
// Answer: {"v":1, system (as one row of the list), hosts:[{host_id, kind (host|cluster|cloud_account), provider, identity, scope, production, machine_name, addresses, fingerprints:[{kind,
//   algorithm, value}] (from the registry stream; null and empty when unknown), first_seen_at, last_seen_at, current_facts, system_ids (every system the host is placed in, in the order they were added, that the caller may read),
//   shared:[{host_id, other_system_id, other_host_id}] (other records of the same machine in other systems that the caller may read),
//   hidden_systems (how many other systems hold the machine that the caller may not read; 0 for a manager)}] (the hosts
//   placed in this system now; a host in several systems is listed in each, with the same facts, and its notes are counted
//   in the system they were written in), facts:{total, limit, items:[fact...]} (the first 100 current facts, by key; the next pages and
//   the filters are in GET .../systems/<id>/facts), documents:[{document_id (`system:<uuid>`, `host:<uuid>` or `area:<id>`),
//   versions, notes, latest:{version, at, sha256, bytes}}]}.
// A fact: {fact_id, host_id, key, value (text, number, boolean or list of text), collector, command (the exact command the
//   value was read with), collected_at, confidence (read, to_confirm), supersedes, gone_at, device, uploaded_by}.
export default defineEventHandler((event) => manage(event, (scope) => systemDetail(scope, pathParam(event, 'system'), getQuery(event))))
