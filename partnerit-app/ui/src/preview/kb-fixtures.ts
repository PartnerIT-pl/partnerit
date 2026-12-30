// PREVIEW-ONLY: fake data of the registry of systems and of the knowledge base for the development preview. Hosts are in
// example.test, identifiers are visibly made up, and a secret appears only as the marker the application would send.
// web01 is in two systems (Shop and Billing): it is listed under both, its notes belong to one or the other, and the
// switches of both apply to it together with its own. web02, web03 and web04 are clones (job-7t6): copies of one disk
// image with the same SSH host key under three names, and web02 and web04 also share an RDP certificate.
import type { AgentFact, AttachReport, CollectedFact, CollectorInfo, DocumentView, FactsView, FactValue, HostFacts, HostRow, LookupView, NotesView, Overview, SettingsView, SystemRow, SystemSwitches } from '../kb-api'

export const SHOP = '5f1c2a9e-0000-4000-8000-00000000a001'
export const BILLING = '5f1c2a9e-0000-4000-8000-00000000a002'
export const WEB01 = '0c2d4e6f-0000-4000-8000-00000000b001'
export const DB01 = '1a3b5c7d-0000-4000-8000-00000000b002'
export const PAY01 = '2b4c6d8e-0000-4000-8000-00000000b003'
export const MAIL01 = '3c5d7e9f-0000-4000-8000-00000000b004'
export const BARE = '4d6e8fa0-0000-4000-8000-00000000b005'
export const WEB02 = '5e7f9ab1-0000-4000-8000-00000000b006'
export const WEB03 = '6f80abc2-0000-4000-8000-00000000b007'
export const WEB04 = '7091bcd3-0000-4000-8000-00000000b008'
const REMOTE = '9e8d7c6b-0000-4000-8000-00000000c001'
const REMOTE2 = '9e8d7c6b-0000-4000-8000-00000000c002'

const hour = 3600_000
const ago = (h: number) => new Date(Date.parse('2026-12-09T09:30:00.000Z') - h * hour).toISOString()

function host(id: string, name: string | null, systems: string[], last: number, address?: string, duplicateOf: HostRow['duplicate_of'] = []): HostRow {
  const a = address ?? (name ? `${name}:22` : '192.0.2.40:22')
  return { host_id: id, short_id: id.slice(0, 8), machine_name: name, address: a, addresses: [a], first_seen: ago(last + 200), last_seen: ago(last), system_ids: systems, duplicate_of: duplicateOf }
}
const SSH = 'ssh-host-key' as const
const RDP = 'rdp-certificate' as const
const clone = (id: string, name: string, kinds: (typeof SSH | typeof RDP)[]) => ({ host_id: id, machine_name: name, kinds })

/** Every host the preview's registry knows; `system_ids` says where each is listed. */
export const hosts: HostRow[] = [
  host(MAIL01, 'mail01.example.test', [], 0),
  {
    ...host(WEB01, 'web01.example.test', [SHOP, BILLING], 1),
    // This window's core (the preview's linked instance), the operations team's jumphost, and a core of another person.
    reachable_from: [
      { instance: 'core-demo-0001', host: 'workstation', account: 'operator', last_connected: ago(1) },
      { instance: 'core-demo-0002', host: 'jump', account: 'operator', last_connected: ago(26) },
      { instance: 'core-demo-0099', host: 'laptop-anna', account: 'anna', last_connected: ago(170) },
    ],
  },
  host(DB01, 'db01.example.test', [SHOP], 20),
  host(PAY01, 'pay01.example.test', [BILLING], 30),
  host(BARE, null, [], 50, '192.0.2.40:2222'),
  host(WEB02, 'web02.example.test', [SHOP], 5, undefined, [clone(WEB03, 'web03.example.test', [SSH]), clone(WEB04, 'web04.example.test', [SSH, RDP])]),
  host(WEB03, 'web03.example.test', [BILLING], 6, undefined, [clone(WEB02, 'web02.example.test', [SSH]), clone(WEB04, 'web04.example.test', [SSH])]),
  host(WEB04, 'web04.example.test', [], 7, undefined, [clone(WEB02, 'web02.example.test', [SSH, RDP]), clone(WEB03, 'web03.example.test', [SSH])]),
]

/** What an agent added by itself: a system, and a host in it that nobody has connected to. */
const INTRANET = '7b8c9d0e-0000-4000-8000-0000000000a1'
export const INTRA01 = '7b8c9d0e-0000-4000-8000-0000000000a2'
export const addedSystem: Omit<SystemRow, 'hosts'> = { id: INTRANET, name: 'Intranet', prefix: 'intra', areas: [], created_at: ago(1), created_by: 'claude:conv-demo-0001', added_by_agent: { agent: 'claude:conv-demo-0001', at: ago(1), why: 'The staff portal, named in the proxy configuration of web01.' } }
export const addedHost: HostRow = { ...host(INTRA01, 'intra01', [INTRANET], 1, 'intra01.example.test:22'), connected: false, awaits_identity: true, added_by_agent: { agent: 'claude:conv-demo-0001', at: ago(1), why: 'Upstream of portal.example.test in the proxy configuration of web01.' } }

/** A second record of web01, written down by an agent under its address; nobody has connected to it (kbmerge, agentmerge). */
export const DUP01 = '8a92cde4-0000-4000-8000-00000000b009'
export const duplicate: HostRow = { ...host(DUP01, null, [BILLING], 2, '192.0.2.10:22'), given_name: 'web01', connected: false, awaits_identity: true, added_by_agent: { agent: 'claude:conv-demo-0001', at: ago(2), why: 'Backend of the shop in the load balancer configuration.' } }
/** Names and addresses as long as they come (kbmerge=long). */
export const LONG01 = '9ba3def5-0000-4000-8000-00000000b00a'
export const longNamed: HostRow = { ...host(LONG01, 'warehouse-reporting-database-replica-03.eu-central-1.internal.example.test', [SHOP, BILLING], 3), addresses: ['warehouse-reporting-database-replica-03.eu-central-1.internal.example.test:22', '[2001:db8:85a3:0000:0000:8a2e:0370:7334]:22', '192.0.2.133:2222'] }

/** The systems without their hosts (the mock lists each host under each of its systems). */
export const systems: Omit<SystemRow, 'hosts'>[] = [
  { id: BILLING, name: 'Billing', prefix: 'bill', areas: ['finance'], created_at: ago(900), created_by: 'alice' },
  { id: SHOP, name: 'Shop', prefix: 'shop', areas: ['retail', 'eu-west'], created_at: ago(600), created_by: 'alice' },
]

/** kbtwin=1: another system with the same name and prefix, in another workspace, with a host of its own. */
export const TWIN = '5f1c2a9e-0000-4000-8000-00000000a0f1'
export const twin: Omit<SystemRow, 'hosts'> = { id: TWIN, name: 'Shop', prefix: 'shop', areas: [], created_at: ago(40), created_by: 'alice' }
export const twinHost: HostRow = host('5f1c2a9e-0000-4000-8000-00000000b0f1', 'stage01.example.test', [TWIN], 9)

const doc = (sys: boolean, path: string, at: string) => ({ path, sha256: (sys ? 'a1' : 'b2').repeat(32), generated_at: at })
const KB = '/home/alice/.local/share/pl.partnerit.app/kb'

export const overview: Overview = {
  systems: [
    {
      id: SHOP,
      name: 'Shop',
      prefix: 'shop',
      areas: ['retail', 'eu-west'],
      notes: 1,
      document: doc(true, `${KB}/systems/${SHOP}/ARCHITECTURE.md`, ago(1)),
      switches: { collection_disabled: false, disabled_count: 1 },
      hosts: [
        { host_id: WEB01, short_id: WEB01.slice(0, 8), machine_name: 'web01.example.test', address: 'web01.example.test:22', system_ids: [SHOP, BILLING], facts: 42, notes: 2, last_collected: ago(1), document: doc(false, `${KB}/hosts/${WEB01}/ARCHITECTURE.md`, ago(1)), switches: { collection_disabled: false, disabled_count: 3 } },
      ],
    },
    {
      id: BILLING,
      name: 'Billing',
      prefix: 'bill',
      areas: ['finance'],
      notes: 0,
      document: doc(true, `${KB}/systems/${BILLING}/ARCHITECTURE.md`, ago(2)),
      switches: { collection_disabled: false, disabled_count: 2 },
      hosts: [
        { host_id: WEB01, short_id: WEB01.slice(0, 8), machine_name: 'web01.example.test', address: 'web01.example.test:22', system_ids: [SHOP, BILLING], facts: 42, notes: 1, last_collected: ago(1), document: doc(false, `${KB}/hosts/${WEB01}/ARCHITECTURE.md`, ago(1)), switches: { collection_disabled: false, disabled_count: 3 } },
      ],
    },
  ],
  unassigned_hosts: [
    { host_id: MAIL01, short_id: MAIL01.slice(0, 8), machine_name: 'mail01.example.test', address: 'mail01.example.test:22', system_ids: [], facts: 0, notes: 1, last_collected: null, document: null, switches: { collection_disabled: false, disabled_count: 0 } },
  ],
}

const MARKER = '<!-- partnerit-kb:notes - the facts above are regenerated from the fact store; the notes below are rendered from the notes record (notes.jsonl), which keeps every note; add notes with kb_note, text typed here by hand is not kept -->'

export const SHOP_DOCUMENT = `# Shop

- **Kind:** system \`${SHOP}\` with 2 host(s)
- **Area:** retail
- **State as of:** facts collected between 2026-12-08 and 2026-12-09.
- Values marked "to be confirmed" were read but could not be checked.

## Nodes

| Host | Identifier | Operating system | Kernel release | Processors | Memory | Last collection |
|---|---|---|---|---|---|---|
| web01.example.test | \`${WEB01.slice(0, 8)}\` | Debian GNU/Linux 12 (bookworm) | 6.1.0-28-amd64 | 4 | 7.8 GB | 2026-12-09 |
| db01.example.test | \`${DB01.slice(0, 8)}\` | Rocky Linux 9.5 | 5.14.0-503.el9 | 8 | 31.2 GB | 2026-12-08 |

## Network and services

### web01.example.test

| Item | Value | Source |
|---|---|---|
| Listening ports | \`22/tcp\`, \`80/tcp\`, \`443/tcp\` | S3 |
| Running services | \`nginx\`, \`ssh\`, \`cron\`, \`php8.2-fpm\` | S4 |
| Application database | \`postgres://shop:[REDACTED:password:1]@db01.example.test/shop\` | S5 |
| Pending updates | 7 (to be confirmed) | S6 |

### db01.example.test

| Item | Value | Source |
|---|---|---|
| Listening ports | \`22/tcp\`, \`5432/tcp\` | S7 |
| Running services | \`postgresql-16\`, \`sshd\`, \`chronyd\` | S8 |

## Facts recorded by agents

What agents learned about the architecture while they worked (over SSH, RDP, VNC, web panels or a local shell), each with the date, the conversation, the session it came from and its basis. A collector's value of the same key wins: it is the one shown above, and a different value here is marked as a conflict.

| Item | Value | Recorded | Basis |
|---|---|---|---|
| \`app.reverse_proxy\` (host) | nginx in front of php8.2-fpm (agrees with the collected value, S4) | 2026-12-09 · \`claude:conv-demo-1\` · ssh session ai-web01 | read /etc/nginx/sites-enabled/shop |
| \`linux.listening\` (host) | \`22/tcp\`, \`443/tcp\` (**conflict:** the collected value \`22/tcp, 80/tcp, 443/tcp\` (S3) is the one shown above) | 2026-12-08 · \`copilot:conv-demo-2\` · web | the firewall panel lists only 22 and 443 |

## Sources

The date is the collector's last run; a run that was cut or failed is not complete and marks nothing gone.

- **S3** \`linux.listening\` on web01.example.test, last run 2026-12-09: \`ss -H -tulpn\`
- **S4** \`linux.services\` on web01.example.test, last run 2026-12-09: \`systemctl list-units --type=service --state=running --no-legend\`
- **S6** \`linux.updates\` on web01.example.test, last run 2026-12-09 (not complete): \`apt list --upgradable\`

${MARKER}

## Notes

Observations and conclusions recorded by people and agents, kept apart from the facts above.

### Notes on web01.example.test

- **Observation** (alice, 2026-12-09): nginx answers 502 on /checkout while php8.2-fpm restarts.
- **Conclusion** (Claude Code, 2026-12-09): the checkout errors come from the nightly restart of php8.2-fpm.
`

export function document(kind: 'system' | 'host', id: string, name: string, exists: boolean): DocumentView {
  const path = `${KB}/${kind === 'system' ? 'systems' : 'hosts'}/${id}/ARCHITECTURE.md`
  if (!exists) return { kind, id, document_id: `${kind}:${id}`, name, exists: false, text: null, redacted: 0, path, sha256: null, generated_at: null, bytes: 0 }
  const text = kind === 'system' ? SHOP_DOCUMENT : SHOP_DOCUMENT.replace('# Shop', `# ${name}`)
  return { kind, id, document_id: `${kind}:${id}`, name, exists: true, text, redacted: 1, path, sha256: 'a1'.repeat(32), generated_at: ago(1), bytes: text.length }
}

export const NOTES: NotesView = {
  document_id: `host:${WEB01}`,
  notes: [
    {
      id: 'note-0001',
      kind: 'observation',
      text: 'nginx answers 502 on /checkout for about 40 seconds every night at 03:10.',
      basis: 'Seen in /var/log/nginx/error.log on 2026-12-08 and 2026-12-09 (upstream prematurely closed connection).',
      author: 'user:preview',
      created_at: ago(26),
      refs: ['linux.services'],
      origin: null,
      system_id: SHOP,
      own: true,
      revision: 1,
      edited_at: ago(20),
      redacted: 0,
    },
    {
      id: 'note-0002',
      kind: 'conclusion',
      text: 'The checkout errors come from the nightly restart of php8.2-fpm by logrotate; a reload would avoid them.',
      basis: 'The 502 times match the postrotate script of /etc/logrotate.d/php8.2-fpm, which runs a restart.',
      author: 'claude:7f3c9a10-0000-4000-8000-000000000001',
      created_at: ago(3),
      refs: ['note-0001'],
      origin: null,
      system_id: SHOP,
      own: false,
      revision: 0,
      edited_at: null,
      redacted: 0,
    },
    {
      id: 'note-0003',
      kind: 'observation',
      text: 'The payment page of Billing is served from this host; its user connects with a password in /etc/billing/env: DB_PASSWORD=[REDACTED:password:1]',
      basis: 'Read by an administrator of another workstation.',
      author: 'user:bob.example',
      created_at: ago(200),
      refs: [],
      origin: { from: 'server', device: 'd3v1ce00-0000-4000-8000-000000000002', remote_host: REMOTE, imported_at: ago(150) },
      system_id: BILLING,
      own: false,
      revision: 0,
      edited_at: null,
      redacted: 1,
    },
  ],
}

const c = (id: string, platform: string, purpose: string, privileged = false): CollectorInfo => ({ id, platform, purpose, privileged })
export const COLLECTORS: CollectorInfo[] = [
  c('windows.identity', 'windows', 'Reads the Windows edition and version.'),
  c('windows.features', 'windows', 'Reads the installed Windows Server roles and features.', true),
  c('windows.firewall', 'windows', 'Reads whether each Windows Firewall profile is enabled.'),
  c('linux.identity', 'linux', 'Reads the operating system name and version.'),
  c('linux.resources', 'linux', 'Reads the processors, the memory and the file systems.'),
  c('linux.lvm', 'linux', 'Reads the LVM volumes (needs root).', true),
  c('linux.network', 'linux', 'Reads the network interfaces.'),
  c('linux.listening', 'linux', 'Reads the listening ports.'),
  c('linux.packages', 'linux', 'Reads the packages.'),
  c('linux.services', 'linux', 'Reads the services.'),
  c('linux.containers', 'linux', 'Reads the containers.'),
  c('linux.accounts', 'linux', 'Counts the accounts.'),
  c('linux.updates', 'linux', 'Counts the pending updates.'),
  c('linux.firewall', 'linux', 'Reads the firewall tools.'),
  c('linux.firewall-rules', 'linux', 'Counts the firewall rules (needs root).', true),
  c('freebsd.identity', 'freebsd', 'Reads the FreeBSD versions.'),
  c('freebsd.packages', 'freebsd', 'Reads the packages.'),
  c('freebsd.firewall', 'freebsd', 'Reads the firewall modules.'),
]

/** The settings view: the target's own switches, and for a host what each of its systems set (`bySystem`). */
export function settings(kind: 'system' | 'host', id: string, name: string, disabled: string[], off: boolean, bySystem: SystemSwitches[]): SettingsView {
  const union = [...new Set([...disabled, ...bySystem.flatMap((s) => s.disabled)])]
  return {
    kind,
    id,
    name,
    applies_to: [{ kind, id }, ...bySystem.map((s) => ({ kind: 'system' as const, id: s.id }))],
    editable: true,
    switches: { disabled, collection_disabled: off },
    effective: { disabled: union, collection_disabled: off || bySystem.some((s) => s.collection_disabled) },
    by_system: bySystem,
    collectors: COLLECTORS,
  }
}

/** What the server answers about web01, which is in Shop and Billing already: Shop is a candidate it is in. */
export function observedWeb(): LookupView {
  return {
    host_id: WEB01,
    machine_name: 'web01.example.test',
    address: 'web01.example.test:22',
    lookup: {
      state: 'known',
      systems: [
        {
          system_id: SHOP,
          name: 'Shop',
          prefix: 'shop',
          areas: ['retail'],
          collision: false,
          local: true,
          placed: true,
          hosts: [{ host_id: REMOTE, machine_name: 'web01.example.test', same_machine_name: true, last_seen_at: ago(4), last_seen_by_user: 'bob', last_seen_by_device: 'd3v1ce00-0000-4000-8000-000000000002' }],
        },
        {
          system_id: '6a7b8c9d-0000-4000-8000-00000000a012',
          name: 'Payments gateway',
          prefix: 'pay',
          areas: ['finance'],
          collision: false,
          local: false,
          placed: false,
          hosts: [{ host_id: REMOTE2, machine_name: 'web01.example.test', same_machine_name: true, last_seen_at: ago(30), last_seen_by_user: 'carol', last_seen_by_device: null }],
        },
      ],
    },
  }
}

/** What the organisation's server answers about mail01 (the observed host of the preview). */
export function observed(state: string, hostId = MAIL01): LookupView {
  const base = { host_id: hostId, machine_name: 'mail01.example.test', address: 'mail01.example.test:22' }
  if (state === 'unknown') return { ...base, lookup: { state: 'unknown' } }
  if (state === 'offline') return { ...base, lookup: { state: 'not_known_now', reason: 'the server cannot be reached' } }
  return {
    ...base,
    lookup: {
      state: 'known',
      systems: [
        {
          system_id: '6a7b8c9d-0000-4000-8000-00000000a010',
          name: 'Mail',
          prefix: 'mail',
          areas: ['office'],
          collision: false,
          local: false,
          hosts: [{ host_id: REMOTE, machine_name: 'mail01.example.test', same_machine_name: true, last_seen_at: ago(5), last_seen_by_user: 'bob', last_seen_by_device: 'd3v1ce00-0000-4000-8000-000000000002' }],
        },
        {
          system_id: '6a7b8c9d-0000-4000-8000-00000000a011',
          name: 'Office mail (old)',
          prefix: 'mail',
          areas: [],
          collision: true,
          local: false,
          hosts: [{ host_id: REMOTE2, machine_name: 'mx-old', same_machine_name: false, last_seen_at: ago(2400), last_seen_by_user: 'carol', last_seen_by_device: null }],
        },
      ],
    },
  }
}

export function attachReport(systemId: string, name: string, secrets: boolean): AttachReport {
  return {
    system: { id: systemId, name, prefix: 'mail', areas: ['office'], created_at: ago(700), created_by: 'bob' },
    created: !secrets,
    differs: secrets ? ['name', 'areas'] : [],
    matched_hosts: [REMOTE],
    unreadable_values: secrets ? 1 : 0,
    import: {
      facts_added: 37,
      facts_known: 0,
      facts_older: secrets ? 4 : 0,
      facts_rejected: secrets ? [{ id: 'fact-0102', reason: 'the value has a shape this knowledge base does not hold' }] : [],
      notes_added: 2,
      notes_known: 0,
      notes_rejected: [],
      secrets: secrets
        ? [
            { rule: 'text.secret.password-assignment', kind: 'password', key: 'service.postfix.relay_password' },
            { rule: 'text.secret.generic-api-key', kind: 'api-key', key: 'env.MAILGUN_KEY' },
            { rule: 'text.secret.private-key', kind: 'private-key', key: null },
          ]
        : [],
      truncated_values: secrets ? 2 : 0,
    },
    system_document: { path: `${KB}/systems/${systemId}/ARCHITECTURE.md`, sha256: 'c3'.repeat(32), changed: true },
    host_document: { path: `${KB}/hosts/${MAIL01}/ARCHITECTURE.md`, sha256: 'd4'.repeat(32), changed: true },
  }
}

// ---- the facts as data (kb_facts): web01 has collected facts and agents' facts (one in conflict, one agreeing, one
// only an agent knows, one imported with a secret's marker) and one of a person; db01 collected ones and two of people, both in
// conflict (one entered here, one that came from the server); every other host none.

const collected = (id: string, key: string, value: FactValue, collector: string, command: string, at: number, extra: Partial<CollectedFact> = {}): CollectedFact => ({
  id,
  key,
  value,
  collector,
  command,
  collected_at: ago(at),
  confidence: 'read',
  origin: null,
  redacted: 0,
  ...extra,
})

const COLLECTED: Record<string, CollectedFact[]> = {
  [WEB01]: [
    collected('fact-w01-01', 'os.release.pretty_name', 'Debian GNU/Linux 12 (bookworm)', 'linux.identity', 'cat /etc/os-release', 30),
    collected('fact-w01-02', 'kernel.release', '6.1.0-28-amd64', 'linux.identity', 'uname -r', 30),
    collected('fact-w01-03', 'hw.processors', 4, 'linux.resources', 'nproc', 30),
    collected('fact-w01-04', 'linux.listening', ['22/tcp', '80/tcp', '443/tcp'], 'linux.listening', 'ss -H -tulpn', 1),
    collected('fact-w01-05', 'linux.services', ['nginx', 'ssh', 'cron', 'php8.2-fpm'], 'linux.services', 'systemctl list-units --type=service --state=running --no-legend', 1),
    collected('fact-w01-06', 'app.database', 'postgres://shop:[REDACTED:password:1]@db01.example.test/shop', 'linux.services', 'systemctl cat php8.2-fpm', 1, { redacted: 1 }),
    collected('fact-w01-07', 'linux.updates.pending', 7, 'linux.updates', 'apt list --upgradable', 1, { confidence: 'to_confirm' }),
    collected('fact-w01-08', 'linux.firewall.active', false, 'linux.firewall', 'nft list ruleset', 1, {
      origin: { from: 'server', device: 'd3v1ce00-0000-4000-8000-000000000002', remote_host: REMOTE, imported_at: ago(150) },
    }),
  ],
  [DB01]: [
    collected('fact-d01-01', 'os.release.pretty_name', 'Rocky Linux 9.5 (Blue Onyx)', 'linux.identity', 'cat /etc/os-release', 40),
    collected('fact-d01-02', 'linux.listening', ['22/tcp', '5432/tcp'], 'linux.listening', 'ss -H -tulpn', 20),
    collected('fact-d01-03', 'linux.services', ['postgresql-16', 'sshd', 'chronyd'], 'linux.services', 'systemctl list-units --type=service --state=running --no-legend', 20),
    collected('fact-d01-04', 'access.ssh.main.port', 22, 'linux.sshd', 'sshd -T', 20),
    collected('fact-d01-05', 'access.ssh.main.account', 'root', 'connection.ssh', 'ssh login', 20),
  ],
}

const agentFact = (f: Omit<AgentFact, 'origin' | 'redacted' | 'system_id' | 'conflict' | 'collected_fact_id'> & Partial<AgentFact>): AgentFact => ({
  origin: null,
  redacted: 0,
  system_id: null,
  conflict: false,
  collected_fact_id: null,
  ...f,
})

const AGENT: Record<string, AgentFact[]> = {
  [WEB01]: [
    agentFact({
      id: 'afact-0001',
      key: 'app.reverse_proxy',
      subject: 'service',
      value: 'nginx in front of php8.2-fpm',
      basis: 'read /etc/nginx/sites-enabled/shop',
      protocol: 'ssh',
      session: 'ai-web01',
      author: 'claude:7f3c9a10-0000-4000-8000-000000000001',
      recorded_at: ago(3),
    }),
    agentFact({
      id: 'afact-0002',
      key: 'linux.listening',
      subject: 'port',
      value: ['22/tcp', '443/tcp'],
      basis: 'the firewall panel lists only 22 and 443',
      protocol: 'web',
      session: 'ai-web-admin-example-test',
      author: 'copilot:2c4e6a80-0000-4000-8000-000000000002',
      recorded_at: ago(26),
      system_id: SHOP,
      conflict: true,
      collected_fact_id: 'fact-w01-04',
    }),
    agentFact({
      id: 'afact-0003',
      key: 'os.release.pretty_name',
      subject: 'os',
      value: 'Debian GNU/Linux 12 (bookworm)',
      basis: 'the login banner of the console',
      protocol: 'ssh',
      session: 'ai-web01',
      author: 'claude:7f3c9a10-0000-4000-8000-000000000001',
      recorded_at: ago(28),
      collected_fact_id: 'fact-w01-01',
    }),
    agentFact({
      id: 'afact-0004',
      key: 'app.payment_settings',
      subject: 'service',
      value: '/etc/billing/env holds DB_PASSWORD=[REDACTED:password:1]',
      basis: 'read by an administrator of another workstation',
      protocol: 'ssh',
      session: null,
      author: 'claude:9a1b2c30-0000-4000-8000-000000000003',
      recorded_at: ago(200),
      system_id: BILLING,
      origin: { from: 'server', device: 'd3v1ce00-0000-4000-8000-000000000002', remote_host: REMOTE, imported_at: ago(150) },
      redacted: 1,
    }),
    // The person emptied the account of a way in.
    agentFact({
      id: 'afact-0005',
      key: 'access.ssh.main.account',
      subject: 'config',
      value: '',
      basis: 'entered in the Systems view',
      protocol: 'other',
      session: null,
      author: 'user:alice.example',
      recorded_at: ago(2),
    }),
  ],
  [DB01]: [
    agentFact({
      id: 'afact-0006',
      key: 'access.ssh.main.port',
      subject: 'network',
      value: 2222,
      basis: 'entered in the Systems view',
      protocol: 'other',
      session: null,
      author: 'user:alice.example',
      recorded_at: ago(2),
      conflict: true,
      collected_fact_id: 'fact-d01-04',
    }),
    agentFact({
      id: 'afact-0007',
      key: 'access.ssh.main.account',
      subject: 'network',
      value: 'deploy',
      basis: 'entered in the Systems view',
      protocol: 'other',
      session: null,
      author: 'user:bob.example',
      recorded_at: ago(30),
      origin: { from: 'server', device: 'd3v1ce00-0000-4000-8000-000000000002', remote_host: REMOTE, imported_at: ago(28) },
      conflict: true,
      collected_fact_id: 'fact-d01-05',
    }),
  ],
}

function hostFacts(h: HostRow, system: string | null): HostFacts {
  // A host's own agent facts with those of its systems (of the one system, in that system's view), as kb_view.rs does.
  const agent = (AGENT[h.host_id] ?? []).filter((f) => f.system_id === null || (system ? f.system_id === system : h.system_ids.includes(f.system_id)))
  return { host_id: h.host_id, short_id: h.host_id.slice(0, 8), machine_name: h.machine_name, collected: COLLECTED[h.host_id] ?? [], agent }
}

/** The answer of `kb_facts` for a system (its hosts by name) or a host, from the mock's current lists. */
export function facts(kind: 'system' | 'host', id: string, name: string, all: HostRow[]): FactsView {
  if (kind === 'host') {
    const h = all.find((x) => x.host_id === id)!
    return { kind, id, name, hosts: [hostFacts(h, null)] }
  }
  const members = all.filter((h) => h.system_ids.includes(id)).sort((a, b) => (a.machine_name ?? '').localeCompare(b.machine_name ?? ''))
  return { kind, id, name, hosts: members.map((h) => hostFacts(h, id)) }
}
