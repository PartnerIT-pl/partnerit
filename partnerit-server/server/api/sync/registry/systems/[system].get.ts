import { BadRequest, describe, NotFound, SystemDeleted } from '../../../../lib/registry'

// GET /api/sync/registry/systems/<system id>?page=1&limit=500&notes_page=1&notes_limit=500: the description of a system for a device that attaches a
// host to it. Any user with a registered device (a bearer access token, as the other sync routes). Every first page is
// recorded (who, device, system, when) for the managers (GET /api/manager/knowledge/downloads), except a first page asked with `refresh=1` by a device that
// has a record of this system already (the periodic refresh of an attached system; any other value of `refresh` is a 400).
// Answer: {"v":1, system:{system_id, name, prefix, areas (the system groups, a list), collision, first_seen_at, last_seen_at},
//   hosts:[{host_id, kind (host|cluster|cloud_account), provider (aws|azure|gcp|null), identity (null for a host; confirmed|not_confirmed for a cluster or an account), authorities:[SHA256:…]
//   (certificate authorities of a cluster), scope (null for a host; for a cluster or an account this system's part of it: {namespaces, regions, tags, resource_groups}, all empty = the whole record),
//   production (null for a host; {record, placement, confirmed}: the marks suggested|confirmed|null of the record and of its placement in this system),
//   machine_name, addresses, fingerprints:[{kind, algorithm, value}] (only of the kinds that fit the record), last_seen_at,
//   reachable_from:[{instance, host, account, last_connected_at}] (the cores that connected to the host record, newest first)}] (the host records placed
//   in this system now, at most 1000),
//   facts:{items:[ (of a cluster or an account only what the scope of its placement covers: namespaces, regions, tags; the rights of a context are reduced to those namespaces; an access entry whose route leads outside the scope is left out whole, except for the caller's own facts of it){fact_id, host_id, key, value, collector, command, collected_at, confidence, supersedes,
//   device:{id,name}, own (true when the account that uploaded it is the caller's)}], page, limit (1 to 500, default 500), total} (the current facts that are not gone, by host and key),
//   notes:[{note_id, document_id, kind, text, basis, author, created_at, refs, revision, edited_at, deleted_at, device, account, own}] (the current version of each; `account` uploaded it, and only
//   the two together name a note: two accounts may have one under the same note_id; a note the person deleted has
//   its deleted_at and no text, so that the device deletes its copy; of `system:<id>` and the notes its hosts have in this system, never
//   notes of another system; oldest first, paged by notes_page (from 1) and notes_limit (1 to 500, default 500); the facts page and the notes page are
//   independent), notes_page, notes_limit, notes_total,
//   agent_facts:[{fact_id, host_id, system_id (null for a fact of the host in every system, else the system it was recorded in), key, value, subject, basis,
//   channel, session, author, recorded_at, device:{id,name}, own, retracted}] (what agents learned about these hosts over any channel: the current one of each host and key,
//   as it holds in this system; the person's own fact (author `user:<label>`, for example a way into a host: key `access.<protocol>[<id>].<field>`) is a row
//   of its own beside an agent's fact of the same key, so one key can come twice (the person's after the agent's); a fact an agent took back has retracted true and a null value and basis, one row for each place it was taken back in, so that
//   the device takes its copy away; by host, key, person; by host and key, paged by agent_facts_page (from 1) and agent_facts_limit (1 to 500, default 500) independently of the
//   facts and the notes), agent_facts_page, agent_facts_limit, agent_facts_total}. A client that ignores notes_page gets the first 500 notes and sees the rest in notes_total. No document text: the application regenerates the document.
// 410 {error:"system_deleted", message, v:1, system_id, deleted_at} for a system deleted on the server, to a manager, an administrator, its first
// reporter and whoever downloaded it; to anybody else it is a 404.
// 404 when the server knows no such system (and for the id of hosts without a system); 400 for a bad id or paging.
export default defineEventHandler(async (event) => {
  const who = await requireDevice(event)
  if ('answer' in who) return who.answer
  try {
    return await describe(who.app.db, who.principal, getRouterParam(event, 'system', { decode: true }) ?? '', getQuery(event))
  } catch (error) {
    if (error instanceof BadRequest) return reply(event, 400, { error: 'invalid_request', message: error.message })
    if (error instanceof SystemDeleted) return reply(event, 410, { v: 1, error: 'system_deleted', message: error.message, system_id: error.systemId, deleted_at: error.deletedAt.toISOString() })
    if (error instanceof NotFound) return reply(event, 404, { error: 'not_found', message: error.message })
    throw error
  }
})
