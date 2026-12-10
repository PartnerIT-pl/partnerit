import { documentVersion } from '../../../../../../lib/manager/knowledge'

// GET /api/manager/knowledge/documents/<document id>/versions/<version>: one version of a document (numbers from 1, as in the
// list of versions). Roles: admin and manager (all), operator (own uploads). 400 when the version is not a whole number, 404 when
// there is none.
// Answer: {"v":1, document_id, version:{version, system_id, at, sha256, bytes, device, uploaded_by}, versions (how many
//   there are), previous (null, or {version, sha256, bytes}), changed (the hash differs from the previous version's),
//   text (always null: the application does not upload the text), notes:[...] (the notes created up to this version's time)}.
export default defineEventHandler((event) => manage(event, (scope) => documentVersion(scope, pathParam(event, 'document'), pathNumber(event, 'version'), getQuery(event))))
