import { issueDetail } from '../../../../../lib/manager/issues'

// GET /api/manager/issues/<device id>/<database id>/<issue id>: one issue with its events. The database id contains a colon
// (`system:<uuid>`): send it percent-encoded. Roles: admin and manager (all), operator (own uploads). 404 when there is none.
// Query (all optional): page, limit (1 to 200; default 50) and order (asc, desc; default asc) page the events by their number.
// Answer: {"v":1, issue (as one row of the list), moved_to (null, or for a deleted issue that left with its moved host, when the caller may
//   read the system it went to: {system_id, system_name, system_namesake, system_workspace, database_id, issue_id, available (the server
//   holds the new issue and the caller may read it)}), database:{database_id, system_id, scope, prefix, journal_position (the
//   journal number the copy is at), last_export_id}, events:{items:[{number, received_at, seq, ts, op (create, update, close,
//   delete, dep_add, dep_remove, comment), actor, record (what `bd events tail` printed: the issue as it was after the change),
//   withheld, rejected_rule}], page, limit, total, order}}.
export default defineEventHandler((event) =>
  manage(event, (scope) => issueDetail(scope, pathParam(event, 'device'), pathParam(event, 'database'), pathParam(event, 'id'), getQuery(event))),
)
