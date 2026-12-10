import { listFacts } from '../../../../../lib/manager/knowledge'

// GET /api/manager/knowledge/systems/<system id>/facts: the facts of one system. By default the current value of each key
// of each host (the latest version that is not gone); with history=1 every stored version.
// Roles: admin and manager (all), operator (own uploads).
// Query (all optional): host (host id), key (exact), prefix (start of the key), q (part of the key, any case), history (1),
//   include_gone (1: keys whose latest version is gone), sort (key, collected_at; default key), order (default asc), page,
//   limit (1 to 200; default 50).
// Answer: {"v":1, "items":[fact...], page, limit, total, sort, order}; a fact is described in GET .../systems/<id>.
export default defineEventHandler((event) => manage(event, (scope) => listFacts(scope, pathParam(event, 'system'), getQuery(event))))
