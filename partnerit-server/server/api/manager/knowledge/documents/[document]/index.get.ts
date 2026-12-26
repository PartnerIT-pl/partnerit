import { documentDetail } from '../../../../../lib/manager/knowledge'

// GET /api/manager/knowledge/documents/<document id>: the versions of one document and its notes. The id has a colon
// (`system:<uuid>`, `host:<uuid>`, `area:<id>`): send it percent-encoded. Roles: admin and manager (all), operator (own
// uploads). 404 when there is none.
// Answer: {"v":1, document_id, system_id (of the document, or of its first version; null without either), system_name (null when
//   unknown or not readable by the caller), system_name_hidden (true when the caller may not read the system's name), versions:[{version (from 1, oldest first), system_id, at, sha256, bytes, device, uploaded_by}],
//   notes:[{note_id, document_id, kind (observation, conclusion), text, basis, author, created_at, edited_at, refs}]} (at most 500 notes).
//   A version is a regeneration of the document; the application uploads its hash and size, not its text.
export default defineEventHandler((event) => manage(event, (scope) => documentDetail(scope, pathParam(event, 'document'), getQuery(event))))
