import { BadRequest, describe, NotFound } from '../../../../lib/registry'

// GET /api/sync/registry/systems/<system id>?page=1&limit=500&notes_page=1&notes_limit=500: the description of a system for a device that attaches a
// host to it. Any user with a registered device (a bearer access token, as the other sync routes). Every first page is
// recorded (who, device, system, when) for the managers (GET /api/manager/knowledge/downloads).
// Answer: {"v":1, system:{system_id, name, prefix, area, collision, first_seen_at, last_seen_at},
//   hosts:[{host_id, machine_name, addresses, fingerprints:[{kind, algorithm, value}], last_seen_at,
//   reachable_from:[{instance, host, account, last_connected_at}] (the cores that connected to the host record, newest first)}] (the host records placed
//   in this system now, at most 1000),
//   facts:{items:[{fact_id, host_id, key, value, collector, command, collected_at, confidence, supersedes,
//   device:{id,name}}], page, limit (1 to 500, default 500), total} (the current facts that are not gone, by host and key),
//   notes:[{note_id, document_id, kind, text, basis, author, created_at, refs}] (of `system:<id>` and the notes its hosts have in this system, never
//   notes of another system; oldest first, paged by notes_page (from 1) and notes_limit (1 to 500, default 500); the facts page and the notes page are
//   independent), notes_page, notes_limit, notes_total}. A client that ignores notes_page gets the first 500 notes and sees the rest in notes_total. No document text: the application regenerates the document.
// 404 when the server knows no such system (and for the id of hosts without a system); 400 for a bad id or paging.
export default defineEventHandler(async (event) => {
  const who = await requireDevice(event)
  if ('answer' in who) return who.answer
  try {
    return await describe(who.app.db, who.principal, getRouterParam(event, 'system', { decode: true }) ?? '', getQuery(event))
  } catch (error) {
    if (error instanceof BadRequest) return reply(event, 400, { error: 'invalid_request', message: error.message })
    if (error instanceof NotFound) return reply(event, 404, { error: 'not_found', message: error.message })
    throw error
  }
})
