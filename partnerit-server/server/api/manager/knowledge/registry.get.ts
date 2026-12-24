import { listRegistry } from '../../../lib/registry'

// GET /api/manager/knowledge/registry: the registry of systems the applications upload (the `registry` stream).
// Roles: admin and manager (all), operator (systems they created or uploaded knowledge about).
// Query (all optional): q (part of the name, prefix or id), workspace (a workspace id: its systems, sub-workspaces included), collisions=1 (only systems whose prefix another system uses), sort
//   (last_seen_at, first_seen_at, name, prefix; default last_seen_at), order (default desc), page, limit (1 to 200).
// Answer: {"v":1, "items":[{system_id, name, prefix, areas (a list), adopted (the first upload was an attach, not a creation),
//   workspace (the workspace the system is shown in, null for none),
//   knowledge (true when the caller can open the knowledge page of the system: knowledge exists for it and the caller may read it),
//   created:{by (the application's user label), user, device, at}, first_seen_at, last_seen_at,
//   hosts:[{host_id, kind (host|cluster|cloud_account), provider, identity, authorities, scope, production (as in the device download), machine_name, addresses, fingerprints:[{kind, algorithm, value}], last_seen_at, system_ids}] (the host
//   records placed in this system now; `system_ids` are the systems a record is placed in that the caller may read, in the order they were added;
//   `hidden_systems`: how many other systems hold the machine that the caller may not read (0 for a manager), without their ids;
//   `duplicate_of`: the clones of the record, other records that share an SSH host key or RDP certificate with it under a
//   different machine name, `[]` for none: `{host_id, machine_name, kinds:["ssh-host-key"|"rdp-certificate"]}` for a record
//   the caller may read, `{hidden:true, kinds}` for one they may not (counted, no name or id); readable ones first by name),
//   collision: null | {hosts: [] (always empty, kept for older pages: a machine in several systems is no collision),
//   prefix:[other system ids with the same prefix that the caller may read], hidden: how many more there are that they may not},
//   shared:[{host_id, other_system_id, other_host_id}] (information, "also in": another host record of the same machine, with
//   the same fingerprint and machine name, is placed in another system the caller may read)}], page, limit, total, sort, order}. Nothing is
//   merged: both identifiers are shown.
export default defineEventHandler((event) => manage(event, (scope) => listRegistry(scope, getQuery(event))))
