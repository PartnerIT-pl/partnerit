import { listAccess } from '../../../../../lib/manager/knowledge'

// GET /api/manager/knowledge/systems/<system id>/access: the ways into the hosts of one system (the access entries, facts of the
// key family `access.<protocol>[<id>].<field>`), read-only. Roles: admin and manager (all), operator (own uploads).
// Query (all optional): include_retired (1: also the entries the person retired).
// Answer: {"v":1, hosts:[{host_id, kind (host|cluster|cloud_account), provider, machine_name, entries:[{protocol, id, address, port, display, url, product, label, account, domain, via,
//   kubernetes, aws_ssm, gcp_iap, azure_bastion (the forward of a web panel, or null),
//   core, serial_port, line (a serial console: the core whose computer has the port, its name and its settings, or null),
//   reached_from:[text], last_used, retired, winner (person, configuration, connection or agent: where the entry's identifying field comes from),
//   conflict, differs:[{field, value, kind, date, basis}] (values that lost to the winning one), outdated:{reason:"gone", since}|null (a collector
//   no longer finds it in the host's configuration), needs_confirmation (the identifying field rests on an agent or an unconfirmed collector),
//   binding (null for a machine's entry; for a context of a cluster or a profile of a cloud account: {core, config, context|profile, server, region, identity, login, rights
//   (reduced to the system's scope), client_version, state, verified_at, label}), updated, sources:[{field, kind, value, date, basis, confidence, fact_id, author, gone_at}] (every fact that gives a field, the winner first)}]}]
//   (only hosts that have an entry). 404 when there is no such system.
export default defineEventHandler((event) => manage(event, (scope) => listAccess(scope, pathParam(event, 'system'), getQuery(event))))
