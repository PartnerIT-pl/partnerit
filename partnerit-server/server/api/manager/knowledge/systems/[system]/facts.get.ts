import { listFacts } from '../../../../../lib/manager/knowledge'

// GET /api/manager/knowledge/systems/<system id>/facts: the facts of one system. By default the current value of each key
// of each host (the latest version that is not gone); with history=1 every stored version.
// Roles: admin and manager (all), operator (own uploads).
// Query (all optional): host (host id), key (exact), prefix (start of the key), q (part of the key, any case), history (1),
//   include_gone (1: keys whose latest version is gone), sort (key, collected_at; default key), order (default asc), page,
//   limit (1 to 200; default 50).
// Answer: {"v":1, "items":[fact...], page, limit, total, sort, order}; a fact is described in GET .../systems/<id>.
// A fact also carries host_name (the registry's machine name of its host; null when unknown or not readable by the caller) and
// current (true for the current version of its host and key; with history=1 older versions have false). other_reporter (of the fact,
// and of the agent's fact in `agent`) is true when its uploaded_by reported neither the host nor the system first.
export default defineEventHandler((event) => manage(event, (scope) => listFacts(scope, pathParam(event, 'system'), getQuery(event))))
