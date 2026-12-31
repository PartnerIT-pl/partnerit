// PREVIEW-ONLY: the commands of the registry of systems and of the knowledge base, answered with fake data
// (kb-fixtures.ts), and the scenario that shows the Systems view and the question "which system is this host?".
//
// Query parameters (with the others of preview/main.ts):
//   view=kb               the Systems view
//   kb=empty|fail|error   a new installation (nothing); the registry cannot be read; the knowledge base cannot be read
//   kbsel=shop|web01|db01|mail01|bare|web02|web04   the item shown (default: the first system); web02 and web04 are clones
//   noteerr=secret|changed                    a note is refused: its text holds a secret, or another device changed it (once)
//   kbopen=<ids>|all|none  groups of the facts opened, by their ids (network,storage; also sources and file), and the page
//                         scrolled to them; all: "Open all" pressed; none: only scrolled there
//   kbdetail=1            with kbopen: "Keys and sources" pressed in every opened group
//   kbfind=<text>         typed into the filter of the facts
//   kbfresh=1             a moment later two values of web01 are read again and differ
//   kbat=notes|manage|describe                the page scrolled to its notes, to its opened "Manage", to what is known
//   kbfilter=<text>       typed into the field that finds an item
//   kbnote=add|edit|delete|refused|changed    a note being written, edited, about to be deleted, refused by the core
//                         (with noteerr=secret) and changed on another device meanwhile (with noteerr=changed)
//   kbform=system|system-edit|system-similar|host|host-empty|host-edit|host-added|host-similar|host-name
//                         the form that adds or edits the shown system or host; its answers about similar entries
//   kbhostdel=open|typed|wrong|done           with a host shown: "Delete host…" pressed (hostsession=1: refused)
//   kbjump=1|fact         the first conflict pressed in the list of conflicts; fact: then its "Show the collected fact"
//   kbfacts=error|old     the facts cannot be read; an older core sends them without the last runs of the collectors
//   kbchange=1            a collector switched off and not saved; kbsave=error: saving it is refused
//   host=known|unknown|offline   a connect recorded mail01 and the server answered so (in the standalone mode the
//                         window sends not_known_now); a notification says so
//   kbadded=1             agents added the system Intranet and its host intra01, which nobody has connected to (kbsel=intra01);
//                         without view=kb the notification says so
//   hostdialog=1          the question opened from the notification
//   kbadd=1               with kbsel=web01: "Add to a system" pressed (the question for a host that has systems)
//   kbout=1               with kbsel=web01: taken out of its first system (Shop)
//   kbchoose=1            with a host without a system (kbsel=web04, a clone): "Choose a system" pressed
//   hostpick=new|attach0|attach1|existing  an option chosen; hostsubmit=1 sends the form
//   kbareas=1|5|bad|full|suggest   with kbform=system or hostpick=new: the system groups field with one group, five, one that
//                         breaks the rule, sixteen (the most), or its suggestions open (Down pressed in the empty field)
//   hosterr=prefix|offline|gone   naming is refused (the prefix is taken), or the attach finds the server offline or the system deleted there
//   kbgone=open|kept|back  the system Shop was deleted on the server: not decided yet; kept as a local copy; the server has it
//                         again when the person keeps it
//   kbdelete=open|typed|wrong|done|missing|busy   with a system shown (kbsel=shop): "Delete system…" pressed; the
//                         name typed; a wrong name typed and Delete pressed; the system deleted; deleted elsewhere
//                         meanwhile; an issue command of the core runs on the system's issue database
//   kbtwin=1              a second system Shop with the prefix shop, with ws=tree in Client Aurora / Test
//   kbmove=one|many|new|taken   with kbsel=web01 or shop: "Move to a system…" of the host, of two chosen hosts, to a new
//                         system in another workspace, to a new one whose prefix is used there; moveerr=unfinished|failed
//   kbmerge=choose|plain|doubts|proven|long|usual   with a host shown (kbsel=web01; usual: kbsel=dup01): "Merge with another
//                         host" pressed; then its second record chosen, with every reason for doubt (and an issue database that
//                         cannot be read), with doubts and proof, with long names; nobody connected to the record it was opened from
//   kbmergedo=ok|untold|turn|changed|slow|pending|problems|fail   the merge itself (untold: Merge pressed without the tick; turn: "Keep the other one"; changed:
//                         refused once, because the records changed; slow: its issues take long; pending: they are not done)
//   agentmerge=1|many|long   an agent merged records while the page was open
//   hostsession=1         an open session to every host: its deletion is refused
//   report=plain|secrets  with host=known: the first candidate attached and its report shown (with secrets: the
//                         imported description held secrets, and some fields differ)
import { auditPlaces } from './fixtures'
import { emit } from './emit'
import { nextTick } from 'vue'
import type { HostRow, Note, SystemRow, SystemSwitches } from '../kb-api'
import { kb, selectTarget } from '../kb'
import { pressInRowMenu } from '../selftest-menu'
import { showView } from '../panels'
import * as K from './kb-fixtures'
import { agents } from './fixtures'
import { INTERNAL, PROD, TEST } from './workspaces-mock'

/** `clouds`: the clusters and cloud accounts (targets-mock.ts), which the registry lists among the hosts. */
export function kbPreview(q: URLSearchParams, standalone: boolean, clouds: { hosts: () => HostRow[]; systems: Omit<SystemRow, 'hosts'>[] }) {
  const mode = q.get('kb')
  let failed = false
  let systems: Omit<SystemRow, 'hosts'>[] = mode === 'empty' ? [] : [...structuredClone(K.systems), ...clouds.systems]
  let hosts: HostRow[] = mode === 'empty' ? [] : structuredClone(K.hosts)
  // kbaddresses=2: web01 is reached at two addresses, one of which may be another machine.
  if (q.get('kbaddresses')) hosts = hosts.map((h) => (h.host_id === K.WEB01 ? { ...h, addresses: [...h.addresses, '192.0.2.21:22'] } : h))
  // kbwaiting=1: an agent's merge brought web01 two addresses that wait for the person (way: at one of them a way in waits too);
  // kbwaitdo=gone|only: the core refuses the decision.
  if (q.get('kbwaiting')) {
    const waiting = [q.get('kbwaiting') === 'way' ? 'web01.example.test:2222' : 'old-web01.example.test:22', '192.0.2.77:22']
    hosts = hosts.map((h) => (h.host_id === K.WEB01 ? { ...h, addresses: [...h.addresses, ...waiting], waiting_addresses: waiting } : h))
  }
  const switches = new Map<string, { disabled: string[]; off: boolean }>([
    [`system:${K.SHOP}`, { disabled: ['linux.updates'], off: false }],
    [`system:${K.BILLING}`, { disabled: ['linux.updates', 'linux.accounts'], off: false }],
    [`host:${K.WEB01}`, { disabled: ['linux.packages'], off: false }],
  ])
  if (q.get('kbadded') === '1') {
    systems = [...systems, K.addedSystem]
    hosts = [...hosts, K.addedHost]
  }
  const merging = q.get('kbmerge')
  if (merging || q.get('agentmerge')) hosts = [...hosts, K.duplicate, ...(merging === 'long' ? [K.longNamed] : [])]
  let mergeRefused = false
  const gone = q.get('kbgone')
  if (gone) systems = systems.map((s) => (s.id === K.SHOP ? { ...s, deleted_on_server: { deleted_at: '2026-12-24T14:20:00.000Z', kept: gone === 'kept' } } : s))
  if (q.get('kbtwin')) {
    systems = [...systems, K.twin]
    hosts = [...hosts, K.twinHost]
  }
  /** The workspace of a system: its own when the preview made it there, else that of the tree of workspaces-mock.ts. */
  const workspaceOf = (s: Omit<SystemRow, 'hosts'>) => (q.get('ws') ? (s.workspace ?? { [K.SHOP]: PROD, [K.BILLING]: INTERNAL, [K.TWIN]: TEST }[s.id] ?? null) : null)
  const prefixUser = (prefix: unknown, workspace: string | null, but?: string) => systems.find((s) => s.id !== but && s.prefix === prefix && workspaceOf(s) === workspace)
  const hostState = q.get('host')
  let created = 0

  /** A host is listed under each of its systems, newest first as the application lists them. */
  const listed = (): SystemRow[] => systems.map((s) => ({ ...s, hosts: [...hosts, ...clouds.hosts()].filter((h) => h.system_ids.includes(s.id)) }))
  const unassigned = () => [...hosts, ...(mode === 'empty' ? [] : clouds.hosts())].filter((h) => !h.system_ids.length)
  const findHost = (id: string) => hosts.find((h) => h.host_id === id) ?? clouds.hosts().find((h) => h.host_id === id)
  const fail = (code: string, data?: Record<string, unknown>): never => {
    throw { code, data }
  }
  /** Notes written in the preview on anything but web01 (whose notes are in the fixtures). */
  const ownNotes: { doc: string; note: Note }[] = []
  let noteNumber = 0
  let noteChangedShown = false
  const noteRefusal = (text: string) => {
    if (q.get('noteerr') === 'secret') fail('kb_note_secret', { rule: 'text.secret.github.token' })
    if (!text.trim()) fail('kb_invalid', { detail: 'note text: must not be empty' })
  }
  const documents = { system: null, host: null, error: null }

  /** Adds (`on`) or removes one placement; the host's other systems stay. */
  function place(hostId: string, systemId: string, on: boolean) {
    const h = findHost(hostId) ?? fail('registry_unknown_host')!
    const ids = on ? (h.system_ids.includes(systemId) ? h.system_ids : [...h.system_ids, systemId]) : h.system_ids.filter((x) => x !== systemId)
    const moved = { ...h, system_ids: ids }
    hosts = hosts.map((x) => (x.host_id === hostId ? moved : x))
    void emit('kb_changed', { revision: Date.now(), kb_seq: 1, documents: [], notes: [], facts: true, settings: false })
    const sys = systems.find((s) => s.id === systemId)
    return { system: sys ? { id: sys.id, name: sys.name, prefix: sys.prefix, areas: sys.areas, created_at: sys.created_at, created_by: sys.created_by } : null, host: moved, documents }
  }

  function subject(kind: string, id: string): { name: string; bySystem: SystemSwitches[]; host?: HostRow } {
    if (kind === 'system') {
      const s = systems.find((x) => x.id === id) ?? fail('kb_unknown_system')!
      return { name: s.name, bySystem: [] }
    }
    const h = findHost(id) ?? fail('kb_unknown_host')!
    const bySystem = h.system_ids.map((sid) => {
      const sw = switches.get(`system:${sid}`) ?? { disabled: [], off: false }
      return { id: sid, name: systems.find((s) => s.id === sid)?.name ?? sid.slice(0, 8), disabled: sw.disabled, collection_disabled: sw.off }
    })
    return { name: h.given_name ?? h.machine_name ?? h.short_id, bySystem, host: h }
  }

  const changed = () => void emit('kb_changed', { revision: Date.now(), kb_seq: 4, documents: [], notes: [], facts: true, settings: true })
  const confirmName = (h: HostRow) => h.given_name ?? h.machine_name ?? h.address ?? h.short_id
  const openSessions = () => (q.get('hostsession') === '1' ? [{ kind: 'ssh', name: 'ai-demo' }] : [])

  /** What a merge of the two would do, as the core says it. */
  function mergeInfo(keep: HostRow, absorb: HostRow) {
    const doubts = merging === 'doubts' || merging === 'proven' || merging === 'long'
    const key = (h: HostRow, algorithm: string) => [`SHA256:FAKE${algorithm}${h.short_id}notARealKey0000000000000000`]
    const name = (h: HostRow) => h.machine_name ?? 'web01-old.example.test'
    const places = (h: HostRow) => [...new Set(h.system_ids.flatMap((id) => systems.filter((s) => s.id === id)).flatMap((s) => workspaceOf(s) ?? []))]
    const named = doubts && merging !== 'proven' ? { ...keep, given_name: keep.given_name ?? 'Shop front' } : keep
    return {
      keep: named, absorb,
      moves: { facts: 41, notes: 3, ways_in: 2, issues: merging === 'doubts' ? null : 2, systems: systems.filter((s) => absorb.system_ids.includes(s.id) && !keep.system_ids.includes(s.id)), addresses: absorb.addresses.filter((a) => !keep.addresses.includes(a)), keys: doubts ? 3 : 0 },
      differences: doubts
        ? [
            { code: 'machine_names', keep: name(keep), absorb: name(absorb) },
            ...['ED25519', 'RSA'].map((algorithm) => ({ code: 'keys', kind: 'ssh-host-key', algorithm, keep: key(keep, algorithm), absorb: key(absorb, algorithm) })),
            { code: 'keys', kind: 'rdp-certificate', algorithm: 'x509', keep: key(keep, 'x509'), absorb: key(absorb, 'x509') },
            ...(merging === 'proven' ? [] : [{ code: 'given_names', keep: named.given_name, absorb: absorb.given_name ?? 'Reports' }, { code: 'workspaces', keep: places(keep), absorb: [...places(absorb), TEST] }]),
          ]
        : [],
      proven: merging === 'proven',
      suggest_swap: keep.connected === false && absorb.connected !== false,
      sessions: doubts ? [{ kind: 'ssh', name: 'user-web01', record: 'keep' }, { kind: 'ssh', name: 'ai-web01-old', record: 'absorb' }] : [],
      state: `${keep.host_id}|${absorb.host_id}|${hosts.length}|${mergeRefused}`,
    }
  }
  const absorbedOf = (h: HostRow) => ({ host_id: h.host_id, short_id: h.short_id, label: h.given_name ?? h.machine_name ?? h.address ?? h.short_id })
  /** The two records become one, as the core does it: the event first, then `kb_changed`. */
  function join(keepId: string, absorbId: string, by: 'person' | 'agent' | 'partnerit', how: string | null = null) {
    const [k, a] = [findHost(keepId)!, findHost(absorbId)!]
    const kept: HostRow = { ...k, given_name: k.given_name ?? a.given_name, addresses: [...new Set([...k.addresses, ...a.addresses])], system_ids: [...new Set([...k.system_ids, ...a.system_ids])] }
    hosts = hosts.filter((h) => h.host_id !== absorbId).map((h) => (h.host_id === keepId ? kept : h))
    const view = { kept, absorbed: absorbedOf(a), by, agent: by === 'agent' ? 'claude:conv-demo-0001' : null, how }
    merged.push(view)
    return { kept, absorbed: view.absorbed, view }
  }
  const merged: unknown[] = []
  const tellMerge = (m: ReturnType<typeof join>) => {
    void emit('registry_hosts_merged', m.view)
    changed()
  }

  /** Answers a command of these two areas; `undefined` for any other command. */
  function handle(cmd: string, args: Record<string, unknown>): { value: unknown } | undefined {
    switch (cmd) {
      case 'registry_systems_list':
        if (mode === 'fail' || (mode === 'failonce' && !failed && (failed = true))) fail('registry_unavailable', { detail: 'the registry of hosts and systems is not open' })
        return { value: listed().sort((a, b) => a.name.localeCompare(b.name)) }
      case 'registry_hosts_unassigned':
        if (mode === 'fail') fail('registry_unavailable')
        // With the audit open the registry also has the cluster and the account that its records are about.
        return { value: [...unassigned(), ...(q.get('view') === 'audit' || q.get('auditplaces') === '1' ? auditPlaces : [])] }
      case 'registry_lookup_host':
        if (standalone) fail('registry_unavailable')
        if (args.hostId === K.WEB01) return { value: K.observedWeb() }
        return { value: K.observed(hostState ?? 'unknown', String(args.hostId)) }
      case 'registry_attach_host': {
        if (q.get('hosterr') === 'offline') fail('registry_offline', { detail: 'the server cannot be reached' })
        if (q.get('hosterr') === 'gone') fail('registry_system_deleted_on_server', { deleted_at: '2026-12-24T14:20:00.000Z' })
        const cand = K.observed('known').lookup
        const picked = cand.state === 'known' ? cand.systems.find((s) => s.system_id === args.systemId) : undefined
        const name = picked?.name ?? 'Mail'
        if (!systems.some((s) => s.id === args.systemId)) systems = [...systems, { id: String(args.systemId), name, prefix: 'mail', areas: ['office'], created_at: new Date().toISOString(), created_by: 'bob' }]
        place(String(args.hostId), String(args.systemId), true)
        return { value: K.attachReport(String(args.systemId), name, q.get('report') === 'secrets') }
      }
      case 'registry_system_create': {
        if (q.get('hosterr') === 'prefix' || systems.some((s) => s.prefix === args.prefix)) fail('registry_prefix_taken', { prefix: args.prefix })
        const id = `7b8c9d0e-0000-4000-8000-0000000000${String(++created).padStart(2, '0')}`
        systems = [...systems, { id, name: String(args.name), prefix: String(args.prefix), areas: (args.areas as string[] | undefined) ?? [], created_at: new Date().toISOString(), created_by: 'alice' }]
        return { value: place(String(args.hostId), id, true) }
      }
      case 'registry_host_assign':
        return { value: place(String(args.hostId), String(args.systemId), true) }
      case 'registry_host_unassign':
        if (!args.systemId) fail('registry_invalid', { detail: 'systemId is required' })
        return { value: place(String(args.hostId), String(args.systemId), false) }
      case 'registry_system_delete': {
        // The contract of job-8nok: the hosts leave the system first, then its knowledge base and issue database go.
        const s = systems.find((x) => x.id === args.system)
        if (!s || q.get('kbdelete') === 'missing') fail('system_not_found', { system: args.system })
        if (args.confirmName !== s!.name) fail('system_name_mismatch', { system: args.system })
        if (q.get('kbdelete') === 'busy') fail('system_busy', { system: args.system })
        const left = hosts.filter((h) => h.system_ids.includes(s!.id)).map((h) => h.host_id)
        hosts = hosts.map((h) => ({ ...h, system_ids: h.system_ids.filter((x) => x !== s!.id) }))
        systems = systems.filter((x) => x.id !== s!.id)
        void emit('kb_changed', { revision: Date.now(), kb_seq: 3, documents: [], notes: [], facts: true, settings: true })
        return { value: new Promise((res) => setTimeout(() => res({ system: s!.id, unassignedHosts: left, removed: { knowledge: true, issues: true } }), 400)) }
      }
      case 'registry_system_keep_local': {
        const s = systems.find((x) => x.id === args.system) ?? fail('system_not_found')!
        if (!s.deleted_on_server || q.get('kbgone') === 'back') {
          systems = systems.map((x) => (x.id === s.id ? { ...x, deleted_on_server: undefined } : x))
          fail('system_not_deleted_on_server')
        }
        const kept = { ...s, deleted_on_server: { ...s.deleted_on_server!, kept: true } }
        systems = systems.map((x) => (x.id === s.id ? kept : x))
        changed()
        return { value: kept }
      }
      // What a person adds, edits and deletes by hand (job-7qhx.27).
      case 'registry_system_add': {
        const name = String(args.name).trim()
        const close = systems.filter((s) => s.name.toLowerCase() === name.toLowerCase())
        if (!name) fail('registry_invalid', { field: 'system name', detail: 'system name is not valid: must not be empty' })
        if (close.length && !args.another) return { value: { state: 'similar', systems: close } }
        if (prefixUser(args.prefix, null)) fail('registry_prefix_taken', { prefix: args.prefix })
        const system = { id: `7b8c9d0e-0000-4000-8000-0000000000${String(++created).padStart(2, '0')}`, name, prefix: String(args.prefix), areas: (args.areas as string[] | undefined) ?? [], created_at: new Date().toISOString(), created_by: 'alice' }
        systems = [...systems, system]
        changed()
        return { value: { state: 'added', system, document_error: null } }
      }
      case 'registry_system_edit_info': {
        const system = systems.find((s) => s.id === args.system) ?? fail('system_not_found')!
        // The fixtures' systems have issues; one made in the preview has none.
        const issues = system.id === K.SHOP || system.id === K.BILLING
        const unknown = q.get('prefixunknown') === '1'
        return { value: { system, prefix_editable: !unknown, prefix_reason: unknown ? 'unknown' : null, issues_prefix: issues ? system.prefix : null, issues_follow: issues && !unknown } }
      }
      case 'registry_system_update': {
        const s = systems.find((x) => x.id === args.system) ?? fail('system_not_found')!
        const prefix = (args.prefix as string | undefined) ?? s.prefix
        if (prefixUser(prefix, workspaceOf(s), s.id)) fail('registry_prefix_taken', { prefix })
        const system = { ...s, name: (args.name as string | undefined) ?? s.name, prefix, areas: args.areas === undefined ? s.areas : (args.areas as string[]) }
        systems = systems.map((x) => (x.id === s.id ? system : x))
        changed()
        return { value: { system, document_error: null, issues_renamed: prefix !== s.prefix && (s.id === K.SHOP || s.id === K.BILLING) ? 9 : 0 } }
      }
      case 'host_move_preview':
      case 'host_move': {
        const ids = args.hostIds as string[]
        const made = args.new as { name: string; prefix: string; workspace: string | null } | undefined
        const from = systems.find((s) => s.id === args.from) ?? fail('system_not_found')!
        const to = made ? null : (systems.find((s) => s.id === args.to) ?? fail('system_not_found')!)
        const used = made && prefixUser(made.prefix, made.workspace)
        const problems = [...(used ? ['prefix_used'] : []), ...(made?.prefix === 'retail' ? ['prefix_unavailable'] : [])]
        const prefix = made?.prefix ?? to!.prefix
        const web = ids.includes(K.WEB01)
        const issue = (n: number, title: string, status = 'open') => ({ id: `${from.prefix}-${n}`, title, status, new_id: `${prefix}-${n}`, staying_hosts: [] as string[] })
        const moving = web ? [issue(12, 'The certificate of shop.example.test expires in nine days'), issue(14, 'Log rotation does not compress the old files'), issue(21, 'Check the new firewall rule after the next deployment'), issue(22, 'nginx logs a warning about a duplicate server name'), issue(25, 'Describe how the static files are built'), issue(26, 'Remove the old TLS settings', 'closed'), issue(27, 'Compare the kernel settings with the other web hosts')] : []
        const staying = web && !ids.includes(K.DB01) ? [{ ...issue(31, 'The shop loses its database connection at night'), new_id: null, staying_hosts: [findHost(K.DB01)!.short_id] }] : []
        if (cmd === 'host_move_preview')
          return {
            value: {
              from, to_name: made?.name ?? to!.name, to_prefix: prefix, to_id: to?.id ?? null, to_exists: Boolean(to),
              hosts: ids.map((id) => { const h = findHost(id)!; return { host_id: id, short_id: h.short_id, name: h.given_name ?? h.machine_name, notes: id === K.WEB01 ? 4 : 1, other_systems: h.system_ids.filter((s) => s !== from.id).map((s) => systems.find((x) => x.id === s)?.name ?? s) } }),
              notes: ids.reduce((n, id) => n + (id === K.WEB01 ? 4 : 1), 0), issues_moving: moving, issues_staying: staying, links_cut: web ? [[`${from.prefix}-31`, `${from.prefix}-12`]] : [],
              agents_losing_access: q.get('ws') === 'tree' ? agents.filter((a) => !a.ended).slice(0, 1).map((a) => ({ terminal: a.terminal, cli: a.cli })) : [], agents_gaining_access: [],
              problems, prefix_used_by: used ? used.id : null, can_move: !problems.length,
            },
          }
        if (problems.length) fail('registry_prefix_taken', { held_by: used?.id, problems })
        if (q.get('moveerr')) fail('host_move_failed', { detail: 'the copy of the issues could not be checked', unfinished: q.get('moveerr') === 'unfinished' })
        const target = to ?? { id: `7b8c9d0e-0000-4000-8000-0000000000${String(++created).padStart(2, '0')}`, name: made!.name, prefix, areas: [], created_at: new Date().toISOString(), created_by: 'alice', workspace: made!.workspace }
        if (!to) systems = [...systems, target]
        hosts = hosts.map((h) => (ids.includes(h.host_id) ? { ...h, system_ids: [...h.system_ids.filter((s) => s !== from.id && s !== target.id), target.id] } : h))
        changed()
        return { value: new Promise((res) => setTimeout(() => res({ moved: { hosts: ids.length, notes: web ? 4 : ids.length, issues: moving.map((i) => ({ old: i.id, new: i.new_id })) }, to: target, created: !to, document_error: null }), 250)) }
      }
      case 'registry_host_add': {
        const at = `${args.address}:${args.port}`
        const there = hosts.filter((h) => h.addresses.includes(at))
        const near = there.length ? there : hosts.filter((h) => h.addresses.some((a) => a.startsWith(`${args.address}:`)) || (!!args.machineName && h.machine_name === args.machineName))
        const apart = !there.length || (!!args.machineName && there.every((h) => h.machine_name && h.machine_name !== args.machineName))
        if (near.length && !(args.another && apart)) return { value: { state: 'similar', reason: there.length ? 'address' : 'similar', hosts: near, can_go_on: apart } }
        const now = new Date().toISOString()
        const short = `c${String(++created).padStart(7, '0')}`
        const host: HostRow = {
          host_id: `${short}-0000-4000-8000-000000000001`, short_id: short, machine_name: (args.machineName as string | null) || null, given_name: (args.name as string | null) || null, address: at, addresses: [at],
          first_seen: now, last_seen: now, system_ids: args.systemId ? [String(args.systemId)] : [], duplicate_of: [], reachable_from: [], connected: false, awaits_identity: true, added_by_agent: null, added_by_person: { user: 'alice', at: now },
        }
        hosts = [host, ...hosts]
        changed()
        return { value: { state: 'added', host, document_error: null } }
      }
      case 'registry_host_update': {
        const h = findHost(String(args.hostId)) ?? fail('registry_unknown_host')!
        const at = args.address === undefined ? h.address : `${args.address}:${args.port}`
        const machine = args.machineName === undefined ? h.machine_name : (args.machineName as string) || null
        if (!h.awaits_identity && (at !== h.address || machine !== h.machine_name)) fail('registry_host_identified', { field: at !== h.address ? 'address' : 'machine name' })
        const host: HostRow = { ...h, address: at, addresses: at === h.address ? h.addresses : [at!], machine_name: machine, given_name: args.name === undefined ? h.given_name : (args.name as string) || null, system_ids: (args.systemIds as string[] | undefined) ?? h.system_ids }
        hosts = hosts.map((x) => (x.host_id === h.host_id ? host : x))
        changed()
        return { value: { state: 'changed', host, document_error: null } }
      }
      case 'registry_hosts_merged':
        return { value: merged }
      case 'host_address_accept':
      case 'host_address_remove': {
        const at = String(args.address)
        const h = findHost(String(args.hostId))!
        const kept = (h.waiting_addresses ?? []).filter((a) => a !== at)
        const decided = { ...h, waiting_addresses: kept, addresses: cmd === 'host_address_remove' ? h.addresses.filter((a) => a !== at) : h.addresses }
        const why = q.get('kbwaitdo')
        if (why === 'only') fail('host_address_only')
        hosts = hosts.map((x) => (x.host_id === h.host_id ? decided : x))
        if (why === 'gone') fail('host_address_not_waiting')
        return { value: { host_id: h.host_id, short_id: h.short_id, address: at, waiting: kept } }
      }
      case 'host_merge_info':
      case 'host_merge': {
        const [k, a] = [findHost(String(args.keep)) ?? fail('registry_unknown_host')!, findHost(String(args.absorb)) ?? fail('registry_unknown_host')!]
        if (k.kind && k.kind !== 'host') fail('registry_not_a_host')
        if (k.host_id === a.host_id) fail('host_merge_same')
        if (cmd === 'host_merge_info') return { value: mergeInfo(k, a) }
        const how = q.get('kbmergedo')
        if (how === 'changed' && !mergeRefused) {
          mergeRefused = true
          hosts = hosts.map((h) => (h.host_id === a.host_id ? { ...h, addresses: [...h.addresses, '192.0.2.99:22'] } : h))
          fail('host_merge_changed')
        }
        if (how === 'fail') fail('registry_error', { detail: 'Permission denied (os error 13)' })
        if (args.state !== mergeInfo(k, a).state) fail('host_merge_changed')
        const m = join(k.host_id, a.host_id, 'person')
        tellMerge(m)
        const value = {
          state: 'merged', host: m.kept, absorbed: m.absorbed, moved: { facts: 38, agent_facts: 3, notes: 3 },
          issues: how === 'pending' ? null : { moved: 2, failed: 0, unread: 0, done: true },
          problems: how === 'problems' ? ['the documents of the system could not be written: Permission denied (os error 13)'] : [],
        }
        return { value: new Promise((res) => setTimeout(() => res(value), how === 'slow' ? 60000 : 250)) }
      }
      case 'registry_host_delete_info': {
        const h = findHost(String(args.hostId)) ?? fail('registry_unknown_host')!
        return { value: { host: h, confirm_name: confirmName(h), systems: systems.filter((s) => h.system_ids.includes(s.id)), notes: 3, facts: 41, ways_in: 4, issues: 1, sessions: openSessions() } }
      }
      case 'registry_host_delete': {
        const h = findHost(String(args.hostId)) ?? fail('registry_unknown_host')!
        if (String(args.confirmName).trim() !== confirmName(h)) fail('host_name_mismatch')
        if (openSessions().length) fail('host_session_open', { sessions: openSessions() })
        hosts = hosts.filter((x) => x.host_id !== h.host_id)
        changed()
        return { value: { host: h.host_id, short_id: h.short_id, systems: h.system_ids, removed: { facts: 41, notes: 2 }, issues_untied: 1, issues_failed: 0, problems: [] } }
      }
      case 'kb_overview':
        if (mode === 'error') fail('kb_unavailable', { detail: 'the knowledge base is not open' })
        return { value: mode === 'empty' ? { systems: [], unassigned_hosts: [] } : K.overview }
      case 'kb_document': {
        const s = subject(String(args.kind), String(args.id))
        const exists = args.id === K.SHOP || args.id === K.WEB01
        return { value: K.document(args.kind as 'system' | 'host', String(args.id), s.name, exists) }
      }
      case 'kb_facts': {
        if (q.get('kbfacts') === 'error') fail('kb_unavailable', { detail: 'the knowledge base is not open' })
        const s = subject(String(args.kind), String(args.id))
        return { value: K.facts(args.kind as 'system' | 'host', String(args.id), s.name, [...hosts, ...clouds.hosts()], q.get('kbfacts') === 'old') }
      }
      case 'kb_notes': {
        // A host's notes of its current systems and its unplaced ones; those of a system it left stay hidden.
        const s = subject(String(args.kind), String(args.id))
        const doc = `${args.kind}:${args.id}`
        if (args.id !== K.WEB01 || !s.host) return { value: { document_id: doc, notes: ownNotes.filter((n) => n.doc === doc).map((n) => n.note) } }
        const ids = s.host.system_ids
        const notes = K.NOTES.notes.filter((n) => (n.system_id === null || ids.includes(n.system_id)) && (!args.system || n.system_id === args.system))
        return { value: { ...K.NOTES, notes } }
      }
      case 'kb_note_add': {
        noteRefusal(String(args.text ?? ''))
        const s = subject(String(args.kind), String(args.id))
        const systems = s.host?.system_ids ?? []
        if (args.kind === 'host' && !args.system && systems.length > 1) fail('kb_note_system_required', { systems })
        const note = { id: `note-own-${++noteNumber}`, kind: (args.noteKind as Note['kind']) ?? 'observation', text: String(args.text).trim(), basis: String(args.basis || 'written by the person'), author: 'user:preview', created_at: new Date().toISOString(), refs: (args.refs as string[]) ?? [], origin: null, system_id: args.kind === 'system' ? String(args.id) : ((args.system as string) ?? systems[0] ?? null), own: true, revision: 0, edited_at: null, redacted: 0 }
        if (args.id === K.WEB01) K.NOTES.notes.push(note)
        else ownNotes.push({ doc: `${args.kind}:${args.id}`, note })
        return { value: note }
      }
      case 'kb_note_edit':
      case 'kb_note_delete': {
        const note = [...K.NOTES.notes, ...ownNotes.map((n) => n.note)].find((n) => n.id === args.noteId)
        if (!note) return fail('kb_note_unknown')
        if (!note.own) fail('kb_note_not_yours')
        if (q.get('noteerr') === 'changed' && !noteChangedShown) {
          // As if another device's version had arrived since the list was read.
          noteChangedShown = true
          Object.assign(note, { revision: note.revision + 1, text: `${note.text} (changed on the laptop)`, edited_at: new Date().toISOString() })
        }
        if (note.revision !== args.revision) fail('kb_note_changed', { revision: note.revision })
        if (cmd === 'kb_note_delete') {
          K.NOTES.notes = K.NOTES.notes.filter((n) => n !== note)
          const i = ownNotes.findIndex((n) => n.note === note)
          if (i >= 0) ownNotes.splice(i, 1)
          return { value: { note_id: note.id, document_id: `host:${K.WEB01}` } }
        }
        if (args.text !== undefined) noteRefusal(String(args.text))
        Object.assign(note, { text: args.text ?? note.text, basis: args.basis ?? note.basis, kind: args.noteKind ?? note.kind, refs: args.refs ?? note.refs, revision: note.revision + 1, edited_at: new Date().toISOString() })
        return { value: { ...note } }
      }
      case 'kb_settings_get':
      case 'kb_settings_set': {
        const s = subject(String(args.kind), String(args.id))
        const key = `${args.kind}:${args.id}`
        if (cmd === 'kb_settings_set') {
          if (q.get('kbsave') === 'error') fail('kb_error', { detail: 'Permission denied (os error 13)' })
          switches.set(key, { disabled: args.disabled as string[], off: Boolean(args.collectionDisabled) })
          void emit('kb_changed', { revision: Date.now(), kb_seq: 2, documents: [], notes: [], facts: false, settings: true })
        }
        const sw = switches.get(key) ?? { disabled: [], off: false }
        return { value: K.settings(args.kind as 'system' | 'host', String(args.id), s.name, sw.disabled, sw.off, s.bySystem) }
      }
      default:
        return undefined
    }
  }

  const until = async (fn: () => unknown, ms = 5000) => {
    const end = performance.now() + ms
    while (!fn() && performance.now() < end) await new Promise((r) => setTimeout(r, 30))
  }
  const el = <T extends HTMLElement>(testid: string) => document.querySelector<T>(`[data-testid=${testid}]`)
  const put = (testid: string, v: string) => {
    const i = el<HTMLInputElement>(testid)
    if (!i) return
    i.value = v
    i.dispatchEvent(new Event(i.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }))
  }
  /** The system groups field as `kbareas` asks; the text typed ends with a comma, so every group is added. */
  const fillAreas = async (testid: string) => {
    const kind = q.get('kbareas')
    const groups: Record<string, string> = {
      '1': 'retail,',
      '5': 'retail, finance, office, infrastructure, eu-west-production,',
      bad: 'retail, Billing EU!,',
      full: `${Array.from({ length: 16 }, (_, i) => `group-${i + 1}`).join(' ')} `,
    }
    if (!kind) return
    const i = el<HTMLInputElement>(testid)
    i?.focus()
    if (kind === 'suggest') i?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }))
    else if (groups[kind]) put(testid, groups[kind])
    await nextTick()
  }
  /** The menu beside Connect on the page of the shown item. */
  const pressInMenu = (item: string) => pressInRowMenu(document.querySelector<HTMLElement>('.kb-detail-head'), item)
  /** Scrolls the page of the shown item until `testid` starts at its top. */
  function scrollPage(testid: string): void {
    const page = el('kb-detail')
    const target = el(testid)
    if (page && target) page.scrollTop += target.getBoundingClientRect().top - page.getBoundingClientRect().top - 8
  }
  const SEL: Record<string, { kind: 'system' | 'host'; id: string }> = {
    shop: { kind: 'system', id: K.SHOP },
    web01: { kind: 'host', id: K.WEB01 },
    db01: { kind: 'host', id: K.DB01 },
    mail01: { kind: 'host', id: K.MAIL01 },
    bare: { kind: 'host', id: K.BARE },
    web02: { kind: 'host', id: K.WEB02 },
    web04: { kind: 'host', id: K.WEB04 },
    intra01: { kind: 'host', id: K.INTRA01 },
    dup01: { kind: 'host', id: K.DUP01 },
  }

  /** The groups of the facts, as the parameters want them (also of a cluster or an account, which targets-mock.ts selects). */
  async function showFacts(): Promise<void> {
    const open = q.get('kbopen')
    if (!open && !q.get('kbfind') && !q.get('kbjump') && !q.get('kbfresh')) return
    await until(() => el('kb-facts-groups') && !kb.detailLoading)
    if (open === 'all') el('kb-facts-all')?.click()
    else for (const id of open && open !== 'none' ? open.split(',') : []) kb.folds[id] = true
    await nextTick()
    if (q.get('kbdetail')) for (const b of document.querySelectorAll<HTMLElement>('[data-testid=kb-facts-detail]')) b.click()
    if (q.get('kbfind')) put('kb-facts-filter', q.get('kbfind')!)
    await nextTick()
    scrollPage('kb-facts')
    const jump = q.get('kbjump')
    if (jump) {
      el('kb-facts-conflict')?.click()
      await new Promise((r) => setTimeout(r, 200))
      if (jump === 'fact') document.querySelector<HTMLElement>('[data-conflict=true] [data-testid=kb-agent-fact-collected]')?.click()
      await new Promise((r) => setTimeout(r, 200))
    }
    if (q.get('kbfresh')) {
      await new Promise((r) => setTimeout(r, 800))
      K.refreshFacts()
      changed()
    }
  }

  async function scenario(): Promise<void> {
    if (q.get('kbadded') === '1' && q.get('view') !== 'kb') {
      const h = K.addedHost
      void emit('registry_system_added', K.addedSystem)
      void emit('registry_host_observed', { host_id: h.host_id, machine_name: h.machine_name, address: h.address, connected: h.connected, added_by_agent: h.added_by_agent, system_ids: h.system_ids, lookup: { state: 'unknown' } })
      await until(() => el('toast-agent-added'))
    }
    if (q.get('view') === 'kb') {
      showView('kb')
      await until(() => kb.loaded)
      const sel = q.get('kbsel')
      if (sel && SEL[sel]) selectTarget(SEL[sel])
      else if (sel) {
        // A system or host made by the scenario of another mock is found by its name.
        const row = [...document.querySelectorAll<HTMLElement>('[data-kb-item]')].find((r) => r.textContent?.includes(sel))
        row?.click()
      }
      await until(() => !kb.detailLoading)
      await nextTick()
      const at = q.get('kbat')
      if (at === 'manage' || q.get('kbout') === '1') {
        kb.manage = true
        await nextTick()
      }
      if (at === 'describe') scrollPage('kb-facts')
      if (!q.get('targetsel')) await showFacts()
      if (q.get('kbfilter')) {
        put('kb-filter', q.get('kbfilter')!)
        await nextTick()
      }
      const note = q.get('kbnote')
      if (note) {
        await until(() => el('kb-notes') && !kb.detailLoading)
        const own = () => document.querySelector<HTMLElement>('[data-testid=kb-note][data-own=true]')
        if (note === 'add' || note === 'refused') el('kb-note-add')?.click()
        else {
          await until(own)
          pressInRowMenu(own(), note === 'delete' ? 'kb-note-delete' : 'kb-note-edit')
        }
        await nextTick()
        if (note === 'refused' || note === 'changed') {
          put('kb-note-text', note === 'refused' ? 'The token of the deploy user is in /root/.netrc' : 'nginx keeps its old configuration after a failed reload; check the exit code.')
          if (el('kb-note-system')) put('kb-note-system', K.SHOP)
          await nextTick()
          el('kb-note-save')?.click()
          await until(() => el('kb-note-refused') || el('kb-note-conflict'))
        }
        scrollPage('kb-notes')
      }
      const form = q.get('kbform')
      if (form === 'system' || form === 'system-similar') el('kb-system-add')?.click()
      else if (form === 'system-edit') pressInMenu('kb-system-edit')
      else if (form === 'host-edit') pressInMenu('kb-host-edit')
      else if (form) el('kb-host-add')?.click()
      if (form) {
        await until(() => el('system-form') || el('host-form'))
        await new Promise((r) => setTimeout(r, 100))
        if (form === 'system-similar') put('system-form-name', 'Shop')
        if (form === 'system') await fillAreas('system-form-area')
        if (form === 'host-added') {
          put('host-form-address', 'backup01.example.test')
          put('host-form-name', 'Backup')
          put('host-form-system', K.SHOP)
        }
        // The same name of the machine at another port, and the very same address.
        if (form === 'host-similar') (put('host-form-address', 'web01.example.test'), put('host-form-port', '2222'))
        if (form === 'host-name') put('host-form-address', 'web01.example.test')
        await nextTick()
        if (form.endsWith('-similar') || ['host-added', 'host-name', 'host-empty'].includes(form)) {
          el(form.startsWith('system') ? 'system-form-save' : 'host-form-save')?.click()
          await until(() => el('system-form-similar') || el('host-form-similar') || el('host-form-address-error') || el('kb-status'))
        }
      }
      const move = q.get('kbmove')
      if (move) {
        if (q.get('kbsel') === 'shop') {
          const boxes = [...document.querySelectorAll<HTMLInputElement>('[data-testid=kb-member-pick]')].slice(0, move === 'many' || move === 'picked' ? 2 : 1)
          for (const box of boxes) {
            box.click()
            await nextTick()
          }
          if (move !== 'picked') el('kb-members-move')?.click()
        } else pressInMenu('kb-host-move')
        if (move !== 'picked') await until(() => el('host-move'))
        if (move === 'new' || move === 'taken') {
          el('host-move-new')?.click()
          await nextTick()
          put('host-move-workspace', move === 'taken' ? PROD : TEST)
        } else if (move !== 'picked') put('host-move-system', q.get('kbtwin') ? K.TWIN : K.BILLING)
        if (move !== 'picked') await until(() => el('host-move-hosts'))
        if (q.get('moveerr')) {
          el('host-move-ok')?.click()
          await until(() => el('host-move-unfinished') || el('host-move-problem'))
        }
      }
      if (merging) {
        pressInMenu('kb-host-merge')
        await until(() => el('host-merge-host'))
        const other = merging === 'long' ? K.LONG01 : merging === 'usual' ? K.WEB01 : K.DUP01
        if (merging !== 'choose') {
          document.querySelector<HTMLElement>(`[data-testid=host-merge-host][data-id="${other}"]`)?.click()
          await until(() => el('host-merge')?.dataset.ready)
        }
        const how = q.get('kbmergedo')
        if (how === 'turn') {
          el('host-merge-swap')?.click()
          await until(() => el('host-merge')?.dataset.ready)
        } else if (how) {
          if (how !== 'untold') el('host-merge-same')?.click()
          // Once per part of the dialog that is not in view yet, then once for the merge.
          for (let n = 0; n < 40 && !el('host-merge-changed') && !el('host-merge-problem') && !el('host-merge-missing') && !document.querySelector('.host-merge [role=status] .loading, .core-register-busy') && el('host-merge'); n++) {
            el('host-merge-ok')?.click()
            await new Promise((r) => setTimeout(r, 120))
          }
          await until(() => el('kb-status') || el('host-merge-changed') || el('host-merge-problem') || el('host-merge-missing') || how === 'slow')
          await new Promise((r) => setTimeout(r, 200))
        }
      }
      const hostDel = q.get('kbhostdel')
      if (hostDel) {
        pressInMenu('kb-host-delete')
        await until(() => el('host-delete-name') || el('host-delete-sessions'))
        const name = /: (.*)$/.exec(document.querySelector('label[for=host-delete-name]')?.textContent ?? '')?.[1] ?? ''
        if (hostDel !== 'open') put('host-delete-name', hostDel === 'wrong' ? 'web' : name)
        await nextTick()
        if (hostDel === 'wrong' || hostDel === 'done') {
          el('host-delete-ok')?.click()
          await until(() => el('toast-host-deleted') || el('host-delete-name-error'))
        }
      }
      if (at === 'notes') scrollPage('kb-notes')
      if (at === 'manage') scrollPage('kb-manage')
      if (q.get('kbout') === '1') {
        el('kb-unassign')?.click()
        await until(() => el('kb-status'))
      }
      if (q.get('kbchoose') === '1') {
        el('kb-choose-system')?.click()
        await until(() => el<HTMLFormElement>('host-dialog') && el<HTMLFormElement>('host-dialog')?.dataset.lookup !== 'looking')
        await until(() => el('host-dialog-clones'))
      }
      if (q.get('kbadd') === '1') {
        pressInMenu('kb-host-place')
        await until(() => el<HTMLFormElement>('host-dialog')?.dataset.lookup === 'known')
      }
      const del = q.get('kbdelete')
      if (del) {
        pressInMenu('kb-system-delete')
        await until(() => el('system-delete-name'))
        await nextTick()
        const name = systems.find((s) => s.id === kb.selected?.id)?.name ?? ''
        const field = el<HTMLInputElement>('system-delete-name')
        const typed = del === 'wrong' ? name.toLowerCase() : del === 'open' ? '' : name
        if (field && typed) {
          field.value = typed
          field.dispatchEvent(new Event('input', { bubbles: true }))
          await nextTick()
        }
        if (del === 'wrong' || del === 'done' || del === 'missing' || del === 'busy') {
          el('system-delete-ok')?.click()
          await until(() => (del === 'done' ? el('toast-system-deleted') : el('system-delete-name-error') || el('system-delete-problem')))
        }
      }
      if (q.get('kbchange') === '1' || q.get('kbsave') === 'error') {
        kb.manage = true
        await until(() => el('kb-collector'))
        document.querySelector<HTMLInputElement>('[data-testid=kb-collector][data-id="linux.listening"]')?.click()
        if (q.get('kbsave') === 'error') {
          await nextTick()
          el('kb-settings-save')?.click()
          await until(() => el('kb-settings-error'))
        }
        scrollPage('kb-collection')
      }
    }
    const byAgent = q.get('agentmerge')
    if (byAgent) {
      const how = byAgent === 'long' ? `Both answer to the same name and the same service tag, which the inventory of the data centre lists once. ${'The load balancer sends the traffic of the shop to this address. '.repeat(5)}` : 'The load balancer lists 192.0.2.10 as web01, and it is the address web01 reports itself.'
      const first = join(K.WEB01, K.DUP01, 'agent', how)
      if (byAgent === 'many') tellMerge(join(K.WEB02, K.WEB04, 'agent', 'One machine that was renamed.'))
      tellMerge(first)
      await until(() => el('toast-agent-merged'))
    }
    if (!hostState) return
    // A connect recorded mail01; in the standalone mode the window never asks a server.
    const payload = standalone ? { ...K.observed('offline'), lookup: { state: 'not_known_now', reason: 'registry_unavailable' } } : K.observed(hostState)
    void emit('registry_host_observed', payload)
    await until(() => el('toast-host-choose'))
    if (q.get('hostdialog') !== '1' && !q.get('report')) return
    el('toast-host-choose')?.click()
    await until(() => el('host-dialog'))
    await until(() => el<HTMLFormElement>('host-dialog')?.dataset.lookup !== 'looking')
    const pick = q.get('report') ? 'attach0' : q.get('hostpick')
    if (pick) {
      const radio = pick.startsWith('attach') ? el(`host-choice-attach-${pick.slice(6)}`) : el(`host-choice-${pick}`)
      // As a person chooses it: the pressed choice has the keyboard. click() alone would leave it on the first one.
      radio?.focus()
      radio?.click()
      await nextTick()
      if (pick === 'new') {
        const set = (testid: string, v: string) => {
          const i = el<HTMLInputElement>(testid)
          if (i) {
            i.value = v
            i.dispatchEvent(new Event('input', { bubbles: true }))
          }
        }
        set('host-system-name', 'Mail')
        set('host-system-prefix', q.get('hosterr') === 'prefix' ? 'shop' : 'mail')
        if (q.get('kbareas')) await fillAreas('host-system-area')
        else set('host-system-area', 'office')
      }
      if (pick === 'existing') {
        const s = el<HTMLSelectElement>('host-system-existing')
        if (s) {
          s.value = K.SHOP
          s.dispatchEvent(new Event('change', { bubbles: true }))
        }
      }
    }
    if (q.get('hostsubmit') === '1' || q.get('report')) {
      await nextTick()
      el('host-submit')?.click()
      await new Promise((r) => setTimeout(r, 300))
    }
  }

  // For the keyboard checks of scripts/preview-shots.mjs: a connect records mail01 now.
  ;(window as unknown as { __kbPreview: unknown }).__kbPreview = {
    observe: (state: string) => void emit('registry_host_observed', standalone ? { ...K.observed('offline'), lookup: { state: 'not_known_now', reason: 'registry_unavailable' } } : K.observed(state)),
  }

  // For the checks of a merge that somebody else makes: `silent` keeps the event back, as while the link is down.
  ;(window as unknown as { __kbMerge: unknown }).__kbMerge = (keep: string, absorb: string, by: 'person' | 'agent' | 'partnerit', silent = false) => {
    const m = join(keep, absorb, by, by === 'agent' ? 'The same machine.' : null)
    if (!silent) tellMerge(m)
  }

  ;(window as unknown as { __kbGap: unknown }).__kbGap = () => void emit('core-events-missed', { seq: null })

  return { handle, scenario, showFacts }
}
