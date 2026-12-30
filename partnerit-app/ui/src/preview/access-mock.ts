// PREVIEW-ONLY: the direct connections (design `direct-connect.md`): the ways into a host, their checks and the probe
// of the default ports (crates/services/src/access.rs, access_probe.rs), and the person's own sessions with an agent's
// request for one (design 6 and 7, still stubs in the application). Fake data only: example.test names, documentation
// addresses, no secret anywhere.
//
// Query parameters (with those of preview/main.ts and kb-mock.ts; the hosts are kb-mock's `kbsel` names):
//   access=none|fail       every host has no way in; the ways in cannot be read
//   probe=slow|fail        the probe of the default ports never ends (its "checking" state) or is refused
//   probeout=known_only|unresolved|no_address|nothing_answered|refused   the probe finds nothing to add for that
//                          reason (refused: the core refuses it with access_probe_no_address; the automatic probe
//                          says nothing of a refusal, so the shot presses "Check the default ports")
//   connect=<host>         the connection dialog of the host (web01, db01, bare, mail01); connectway=<protocol>:<id> an
//                          entry chosen (web:proxmox, vnc:console, rdp:main); connectcore=wss another core chosen (with
//                          cores=many); connecterr=1 the connection is refused (person_session_open)
//   connectwait=ask|late|slow  an open command with an `attempt` (connect-attempt.ts) asks a question and waits for its
//                          answer, or waits until it is cancelled
//   connectaddr=<text>     the connection dialog of that typed address; connectproto=rdp|vnc|web the protocol chosen
//   webway=ssh|kubernetes|aws_ssm|gcp_iap|azure_bastion   with connectproto=web (or a web entry): that way of reaching the
//                          panel chosen (WebWayFields.vue); webwayfill=1 fills its fields with fake values
//   webfail=<kind>         user_web_open is refused with that kind of user_web_open_failed and the core's English detail
//                          (login_expired, tool_missing, forward_failed, timed_out, not_linked, bad_kubernetes, ...)
//   webtunnel=ssh|kubernetes|aws_ssm|gcp_iap|azure_bastion   with person=1: the web panel is reached through that tunnel;
//                          webtunnelstate=open|opening|waiting|ended|restarted|restarted-before|gone|failed its state (opening: only the
//                          tunnel's row is there and its forward is being opened; waiting: it is open, the page is not there;
//                          ended: as an older core sends it; restarted: the core started the forward again just now, or a
//                          minute ago; gone, failed: the kept row of a session whose tunnel ended or did not open)
//   webtunnelcore=old      a core that does not say that the session of an open tunnel is still being opened
//   webtunnelpage=none     with gone: the browser had no page when the tunnel ended
//   webtunnelreason=<code>, webtunnelcause=<code>  with gone and failed: the core's codes
//   accessrace=1           an agent adds a route (`via`) to the entry while its confirmation is on its way, and the ways in
//                          are read again before it is answered
//   connectsign=entra      with the RDP form: a Microsoft Entra account chosen; connectaccount=, connectdevice= those fields typed
//   connectgo=1            with connect or connectaddr: Connect pressed
//   connectfail=1          an open command with an `attempt` fails, as nothing listens on the port (after its question,
//                          with connectwait=ask); an SSH login ends in its terminal; connectfail=entra_…: that failure of
//                          the sign-in with a Microsoft Entra account; connectfail=foreign: another account
//                          of the core's computer listens on the port
//   picker=1               the picker "Connect to a host"; pickq=<text> typed into it
//   webentries=1           web panels recorded inside the cluster prod-eu and the subscription shop-azure (with targets=on)
//   accessdialog=add|edit  the access-entry dialog of the host shown (kbsel); accessproto=rdp|vnc|web the protocol
//                          chosen; accesserr=exists (with access=route) a panel recorded already, needed the saved address
//                          cleared, or secret|invalid|way: saved and refused as a secret, sent with
//                          a bad port, or refused for its tunnel; empty: Save pressed with nothing entered or the saved product cleared
//   ask=<host>             "Ask an agent to find it" for the host; askto=new chooses "Start a new agent"; askempty=1
//                          empties the task and presses Send; asksend=1 presses Send (the notifications that follow)
//   accessdelete=ask       the retired ways in shown (of the host; with targets=on and webentries=1 of the record, whose first panel
//                          is then retired) and Delete pressed on the first one; shown: no question. What the core answers to it:
//                          fail, back (it is in use again), gone (deleted already), else done
//   kbscroll=access        with view=kb: the host's ways in scrolled into view
//   checkvia=1             with view=kb and cores=many: the other core chosen for the checks and the first entry checked
//                          through it (shown, marked not stored)
//   probevia=1             with connect=bare and cores=many: the other core chosen for the probe, and the probe run
//   person=1               the person's own sessions: an SSH session (yours), a remote desktop handed to Claude Code and
//                          a web panel an agent asks for; persontab=ssh|rdp|web shows that one's tab
//   noshell=program|prompt|unclear  with person=1: the login of the SSH session ended without a shell, and what its screen shows
//   hostkey=unverified     with person=1: ssh accepted the host's key without a question
//   hostdiffers=1          with person=1: the key, or the certificate, of the SSH and the RDP session matched none recorded
//                          for the host
//   handover=1             Claude Code asks for the SSH session user-web01 (the notification); handover=answer the
//                          person went to it from the notification; handover=timeout the question closed unanswered;
//                          handovererr=command_line|program_running|shell the person granted it and the core could not
//                          hand it over (`session-handover-outcome` not_ready with the core's English reason)
import { showView } from '../panels'
import { pressInRowMenu } from '../selftest-menu'
import { nextTick } from 'vue'
import { connectUi, loadWays, openConnect, openEntryDialog, openAskAgent, openConnectAddress, typedAddress, type AccessEntry, type HostAccess, type Probed } from '../access'
import { shownCore, type PersonView, type SessionRow } from '../api'
import { kb, reloadKb } from '../kb'
import { openDesktopTab, openPersonView, workspace } from '../workspace'
import type { HandoverQuestion } from '../person-sessions'
import type { ConnectQuestion } from '../workspace-questions'
import { connectAsk, outsideView } from './workspaces-mock'
import { emit } from './emit'
import { consoleEntries } from './console-mock'
import * as K from './kb-fixtures'
import { recordPanels } from './targets-mock'
import { rdpQuestions } from './fixtures'

const day = (d: string) => `${d}T09:12:00.000Z`
const CORE = 'operator@workstation (core-demo-0001)'
const HOSTS: Record<string, string> = { web01: K.WEB01, db01: K.DB01, bare: K.BARE, mail01: K.MAIL01, web02: K.WEB02, web04: K.WEB04 }

/** Fake values for the fields of each way of reaching a web panel (webwayfill=1). */
const WAY_FILL: Record<string, Record<string, string>> = {
  ssh: { via: 'deploy@jump.example.test', viaTo: '10.0.0.15:8006' },
  kubernetes: { context: 'prod-eu', namespace: 'monitoring', name: 'grafana', port: '3000' },
  aws_ssm: { profile: 'shop-sso', instanceId: 'i-0123456789abcdef0', port: '8080' },
  gcp_iap: { project: 'demo-lab-123', zone: 'europe-central2-a', instance: 'admin-vm', port: '8080' },
  azure_bastion: { subscription: '00000000-0000-4000-8000-0000000000a1', bastionGroup: 'shop-net-rg', bastion: 'shop-bastion', vmGroup: 'shop-vm-rg', vm: 'admin-vm', port: '443' },
}
/** The core's English details of user_web_open_failed (crates/services/src/web_person.rs and the forwards), fake values. */
const WEB_FAIL: Record<string, string> = {
  login_expired: 'the login for the subscription 00000000-0000-4000-8000-0000000000a1 has expired or was never made; the person has to log in again with: az login --tenant 00000000-0000-4000-8000-0000000000f1. PartnerIT never starts the login',
  tool_missing: 'az network bastion tunnel needs the bastion extension of the Azure CLI on this core: az extension add --name bastion',
  forward_failed: 'kubectl port-forward exited: error: services "grafana" not found',
  timed_out: 'the tunnel did not open its local port within 30 seconds',
  not_linked: 'the context prod-eu is not linked to a record of this core',
  bad_kubernetes: 'a Kubernetes way needs a namespace, a service or a pod and a port',
  no_context: 'no context of kubectl is linked to this record',
}
/** The web session of person=1 reached through each tunnel (webtunnel=): the row's own fields and its tunnel row. */
const TUNNEL = {
  ssh: { tunnelKind: 'ssh', binding: 'deploy@jump.example.test:22', remote: '10.0.0.15:8006', target: 'https://10.0.0.15:8006/', host: '10.0.0.15', web: { via: 'deploy@jump.example.test', via_remote: '10.0.0.15:8006' } },
  kubernetes: { tunnelKind: 'kubernetes', binding: 'prod-eu', remote: 'monitoring/service/grafana:3000', target: 'http://grafana.monitoring:3000/', host: 'prod-eu', web: { kubernetes: 'prod-eu', kubernetes_forward: 'monitoring/service/grafana:3000' } },
  aws_ssm: { tunnelKind: 'aws_ssm', binding: 'shop-sso', remote: 'i-0123456789abcdef0:8080', target: 'http://i-0123456789abcdef0:8080/', host: 'i-0123456789abcdef0', web: { aws_ssm: 'shop-sso', aws_ssm_forward: 'i-0123456789abcdef0:8080' } },
  gcp_iap: { tunnelKind: 'gcp_iap', binding: 'demo-lab-123', remote: 'europe-central2-a/admin-vm:8080', target: 'http://admin-vm:8080/', host: 'admin-vm', web: { gcp_iap: 'demo-lab-123', gcp_iap_forward: 'europe-central2-a/admin-vm:8080' } },
  azure_bastion: { tunnelKind: 'azure_bastion', binding: '00000000-0000-4000-8000-0000000000a1', remote: 'shop-net-rg/shop-bastion/shop-vm-rg/admin-vm:443', target: 'https://admin-vm:443/', host: 'admin-vm', web: { azure_bastion: '00000000-0000-4000-8000-0000000000a1', azure_bastion_forward: 'shop-net-rg/shop-bastion/shop-vm-rg/admin-vm:443' } },
} as const

let fact = 0
const src = (field: string, kind: AccessEntry['sources'][number]['kind'], value: AccessEntry['sources'][number]['value'], date: string, basis: string, extra: Partial<AccessEntry['sources'][number]> = {}) => ({
  field,
  kind,
  value,
  date: day(date),
  basis,
  confidence: kind === 'configuration' ? ('read' as const) : null,
  fact_id: `fact-${++fact}`,
  ...extra,
})
const entry = (e: Partial<AccessEntry> & Pick<AccessEntry, 'protocol' | 'id' | 'sources'>): AccessEntry => ({
  address: null,
  port: null,
  display: null,
  url: null,
  product: null,
  label: null,
  account: null,
  domain: null,
  via: null,
  reached_from: [],
  last_used: null,
  retired: false,
  winner: e.sources[0]?.kind ?? null,
  conflict: false,
  differs: [],
  outdated: null,
  needs_confirmation: false,
  updated: day('2026-12-10'),
  last_check: null,
  ...e,
})

/** web01: one of each kind of entry and mark. */
function web01(): AccessEntry[] {
  const agentPort = src('url', 'agent', 'https://web01.example.test:8006/', '2026-12-08', 'pveproxy listens on 8006 (ss -ltnp)', { author: 'claude:7f3c9a10-0000-4000-8000-000000000001' })
  return [
    entry({
      protocol: 'ssh',
      id: 'main',
      port: 2222,
      account: 'deploy',
      sources: [src('port', 'person', 2222, '2026-12-10', ''), src('account', 'person', 'deploy', '2026-12-10', '')],
      conflict: true,
      differs: [{ field: 'port', value: 22, kind: 'configuration', date: day('2026-12-09'), basis: 'sshd_config: Port 22' }],
      reached_from: [CORE],
      last_used: day('2026-12-14'),
      last_check: { status: 'answers', detail: 'SSH-2.0-OpenSSH_9.6p1', date: '2026-12-14T08:40:00Z', target: 'web01.example.test:2222', core: CORE },
    }),
    entry({
      protocol: 'web',
      id: 'proxmox',
      url: 'https://web01.example.test:8006/',
      product: 'Proxmox VE',
      sources: [agentPort, src('product', 'agent', 'Proxmox VE', '2026-12-08', 'pveversion', { author: 'claude:7f3c9a10-0000-4000-8000-000000000001' })],
      needs_confirmation: true,
    }),
    entry({
      protocol: 'rdp',
      id: 'main',
      port: 3389,
      sources: [src('port', 'configuration', 3389, '2026-11-20', 'xrdp.ini: port=3389', { gone_at: day('2026-12-01') })],
      outdated: { reason: 'gone', since: day('2026-12-01') },
      last_check: { status: 'no_answer', detail: 'connection refused', date: '2026-12-13T16:05:00Z', target: 'web01.example.test:3389', core: CORE },
    }),
    entry({
      protocol: 'vnc',
      id: 'console',
      display: 1,
      label: 'Console of the build user',
      via: 'demo-admin@jump.example.test:22',
      sources: [src('display', 'person', 1, '2026-12-05', ''), src('via', 'person', 'demo-admin@jump.example.test:22', '2026-12-05', '')],
    }),
  ]
}
/** access=route: a page this core opened itself, a route an agent chose, and what another core shared. */
const routes = (): AccessEntry[] => [
  entry({
    protocol: 'web',
    id: 'https-443',
    url: 'https://panel.example.test/',
    via: 'demo-admin@jump.example.test:22',
    sources: [
      src('url', 'connection', 'https://panel.example.test/', '2026-12-14', 'web session', { confidence: 'read' }),
      src('url', 'agent', 'https://other.example.test/', '2026-12-13', 'read from the runbook', { author: 'user:bob.example', elsewhere: true }),
      src('product', 'agent', 'Cockpit', '2026-12-12', 'entered in the Systems view', { author: 'user:bob.example', elsewhere: true }),
      src('via', 'connection', 'demo-admin@jump.example.test:22', '2026-12-14', 'web session', { confidence: 'to_confirm', by_agent: true }),
    ],
    conflict: true,
    differs: [{ field: 'url', value: 'https://other.example.test/', kind: 'agent', date: day('2026-12-13'), basis: 'read from the runbook' }],
    needs_confirmation: true,
  }),
]
const RETIRED = (): AccessEntry =>
  entry({ protocol: 'ssh', id: 'old', port: 22022, account: 'root', retired: true, sources: [src('port', 'person', 22022, '2026-10-02', '')] })

/** db01: a plain RDP server read from the configuration and a direct VNC display. */
const db01 = (): AccessEntry[] => [
  entry({ protocol: 'rdp', id: 'main', port: 3389, account: 'demo-admin', domain: 'EXAMPLE', sources: [src('port', 'configuration', 3389, '2026-12-01', 'TermService listening on 3389')] }),
  entry({ protocol: 'vnc', id: 'main', port: 5900, sources: [src('port', 'connection', 5900, '2026-12-11', 'connected')], reached_from: [CORE], last_used: day('2026-12-11') }),
]

/** webentries=1: panels reached through a tunnel into the records of targets-mock.ts, by record. */
const panels = (): Record<string, AccessEntry[]> => ({
  'c1000000-0000-4000-8000-000000000001': [
    entry({
      protocol: 'web', id: 'http-3000', url: 'http://grafana.monitoring:3000/', product: 'Grafana', kubernetes: 'monitoring/service/grafana:3000',
      sources: [src('url', 'person', 'http://grafana.monitoring:3000/', '2026-12-18', ''), src('product', 'person', 'Grafana', '2026-12-18', ''), src('kubernetes', 'person', 'monitoring/service/grafana:3000', '2026-12-18', '')],
    }),
    entry({
      protocol: 'web', id: 'https-8443', url: 'https://argocd.example.test:8443/', product: 'Argo CD', kubernetes: 'argocd/service/argocd-server:443',
      sources: [
        src('url', 'connection', 'https://argocd.example.test:8443/', '2026-12-20', 'web session', { confidence: 'to_confirm', by_agent: true }),
        src('kubernetes', 'connection', 'argocd/service/argocd-server:443', '2026-12-20', 'web session', { confidence: 'to_confirm', by_agent: true }),
      ],
      needs_confirmation: true,
    }),
  ],
  'a1000000-0000-4000-8000-000000000002': [
    entry({
      protocol: 'web', id: 'https-443', url: 'https://admin-vm.shop.example.test/', label: 'Admin panel of the shop', azure_bastion: 'shop-net-rg/shop-bastion/shop-vm-rg/admin-vm:443',
      sources: [src('url', 'person', 'https://admin-vm.shop.example.test/', '2026-12-18', ''), src('azure_bastion', 'person', 'shop-net-rg/shop-bastion/shop-vm-rg/admin-vm:443', '2026-12-18', '')],
    }),
  ],
})

export function accessPreview(q: URLSearchParams, rows: { get: () => SessionRow[]; set: (s: SessionRow[]) => void }) {
  const mode = q.get('access')
  const store = new Map<string, AccessEntry[]>()
  const probed = new Set<string>()
  /** The web panels inside the clusters and cloud accounts of targets-mock.ts (webentries=1), whose list shows them. */
  const inside = (hostId: string): AccessEntry[] => (q.get('webentries') === '1' ? (panels()[hostId] ?? []).map((e, i) => (i === 0 && q.get('accessdelete') ? { ...e, retired: true } : e)) : [])
  const entriesOf = (hostId: string) => {
    if (!store.has(hostId)) store.set(hostId, mode === 'none' ? [] : mode === 'route' ? routes() : mode === 'console' ? consoleEntries(entry, src) : hostId === K.WEB01 ? [...web01(), RETIRED()] : hostId === K.DB01 ? db01() : inside(hostId))
    return store.get(hostId)!
  }
  const plainOf = (hostId: string) => JSON.parse(JSON.stringify(entriesOf(hostId))) as AccessEntry[]
  recordPanels.of = (record) => plainOf(record).filter((e) => e.protocol === 'web' && !e.retired)
  /** The core says that the knowledge base changed; the list of clusters and accounts is then read again. */
  const recordChanged = (hostId: string) => void (/^[ac]1000000-/.test(hostId) && emit('kb_changed', { revision: Date.now(), kb_seq: 1, documents: [], notes: [], facts: true, settings: false }))
  const fail = (code: string, data?: Record<string, unknown>): never => {
    throw { code, data }
  }
  const view = (hostId: string, retired: boolean): HostAccess => ({
    host_id: hostId,
    entries: entriesOf(hostId).filter((e) => retired || !e.retired),
    fingerprints: [{ kind: 'ssh-host-key', algorithm: 'ED25519', value: 'SHA256:FAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfake00' }],
    probe: mode === 'none' || hostId === K.BARE || hostId === K.MAIL01 ? (probed.has(hostId) ? 'done' : 'pending') : 'done',
    probed_at: probed.has(hostId) ? new Date().toISOString() : null,
  })

  // ---- the person's sessions
  const asked: (HandoverQuestion | ConnectQuestion)[] = []
  const claude = { kind: 'agent' as const, id: 'conv-dem', cli: 'claude' as const, terminal: 'term-agent-1' }
  const person = (custody: PersonView['custody'], delegate: PersonView['delegate'], request: PersonView['request'], hostId: string | null, differs = false, unverified = false): PersonView => ({
    custody,
    by: 'operator',
    delegate,
    request,
    requests: request ? 1 : 0,
    host_id: hostId,
    host_differs: differs,
    ...(unverified ? { host_key: 'unverified' as const } : {}),
    logged_in: true,
    prompt_seen: true,
  })
  const personRows = (): SessionRow[] => [
    {
      kind: 'ssh', name: 'user-web01', target: 'deploy@web01.example.test:2222', host: 'web01.example.test', systems: ['Demo shop'], system_assigned: true,
      account: 'deploy', phase: 'ready', state: q.get('noshell') ? 'BUSY' : 'READY', holder: null, lease_left_secs: null, paused: null, jobs: [], last_command: null,
      ...(q.get('noshell') ? { no_shell: true, no_shell_shows: q.get('noshell') as 'program' } : {}),
      person: person(q.get('handover') ? 'requested' : 'yours', null, q.get('handover') ? claude : null, K.WEB01, q.get('hostdiffers') === '1', q.get('hostkey') === 'unverified'),
    },
    {
      kind: 'rdp', name: 'user-win-app01', target: 'win-app01.example.test:3389', host: 'WIN-APP01', systems: ['Demo shop'], system_assigned: true,
      account: 'EXAMPLE\\demo-admin', phase: 'ready', state: 'READY', holder: claude, lease_left_secs: 480, paused: null, jobs: [], last_command: null,
      desktop: { width: 1280, height: 800 }, person: person('with_agent', claude, null, null, q.get('hostdiffers') === '1'),
    },
    {
      kind: 'web', name: 'user-web01-proxmox', target: 'https://web01.example.test:8006/', host: 'web01.example.test', systems: ['Demo shop'], system_assigned: true,
      account: '', phase: 'ready', state: 'READY', holder: null, lease_left_secs: null, paused: null, jobs: [], last_command: null,
      desktop: { width: 1280, height: 800 },
      web: {
        origin: 'https://web01.example.test:8006',
        url: 'https://web01.example.test:8006/',
        title: 'web01 - Proxmox Virtual Environment',
        purpose: '',
        tabs: [{ tab: 'tab-pve-1', url: 'https://web01.example.test:8006/', title: 'web01 - Proxmox Virtual Environment', current: true }],
        dialog: null,
        placement: 'core',
      },
      person: person('requested', null, { kind: 'agent', id: 'conv-de2', cli: 'copilot', terminal: 'term-agent-2' }, K.WEB01),
    },
  ]
  /** The web row reached through a tunnel (webtunnel=), in its state, and the tunnel row of the core's forward. */
  const tunnelled = (rows: SessionRow[]): SessionRow[] => {
    const kind = q.get('webtunnel') as keyof typeof TUNNEL | null
    if (!kind || !TUNNEL[kind]) return rows
    const state = q.get('webtunnelstate') ?? 'open'
    const t = TUNNEL[kind]
    const out: SessionRow[] = []
    for (const r of rows) {
      if (r.kind !== 'web') {
        out.push(r)
        continue
      }
      const web: NonNullable<SessionRow['web']> = { ...r.web!, url: 'http://127.0.0.1:41873/', origin: 'http://127.0.0.1:41873', ...t.web }
      const row: SessionRow = { ...r, target: t.target, host: t.host, web, ...(state === 'ended' ? { state: 'ENDED' as const, phase: 'closed' as const } : {}) }
      const steady = { state: 'open' as const, restarts: 0, restart_limit: null, restart_window_secs: null, restart_reason: null, restarted_at_ms: null, reason: null, cause: null, ended_at_ms: null }
      if (state.startsWith('restarted')) web.tunnel_state = { ...steady, restarts: 2, restart_limit: 3, restart_window_secs: 120, restart_reason: 'ended', restarted_at_ms: Date.now() - (state === 'restarted' ? 0 : 60_000) }
      // An agent's session that is gone: nobody has it, and one that never opened has no page.
      if (state === 'gone' || state === 'failed') {
        const reason = q.get('webtunnelreason') ?? (state === 'gone' ? 'restarts_exhausted' : 'login_expired')
        const restarted = reason === 'restarts_exhausted' ? { restarts: 3, restart_limit: 3, restart_window_secs: 120, restart_reason: 'ended', restarted_at_ms: Date.now() - 20_000 } : {}
        web.tunnel_state = { ...steady, ...restarted, state: state === 'gone' ? 'ended' : 'failed', reason, cause: q.get('webtunnelcause'), ended_at_ms: Date.now() - 5000 }
        web.purpose = 'Read the disk usage panel'
        web.tabs = []
        if (state === 'failed') web.title = ''
        if (q.get('webtunnelpage') === 'none') Object.assign(web, { title: '', url: '' })
        out.push({ ...row, name: 'ai-web-panel', state: 'ENDED', phase: 'closed', person: null, holder: null, paused: null, web })
        continue
      }
      const tunnel: SessionRow = {
        kind: 'tunnel', name: r.name, target: t.binding, host: t.tunnelKind === 'ssh' ? 'jump.example.test' : t.remote.split('/').pop()!, systems: [], system_assigned: false, account: t.tunnelKind === 'ssh' ? 'deploy' : '',
        ...(state === 'opening' && t.tunnelKind !== 'ssh' ? { phase: 'connecting' as const, state: 'CONNECTING' as const } : { phase: 'ready' as const, state: 'OPEN' as const }),
        holder: null, lease_left_secs: null, paused: null, jobs: [], last_command: null, tunnel: { kind: t.tunnelKind, local: state === 'opening' && t.tunnelKind !== 'ssh' ? '' : '127.0.0.1:41873', remote: t.remote, ...(q.get('webtunnelcore') === 'old' ? {} : { session_opening: state === 'opening' || state === 'waiting' }) },
      }
      if (state === 'opening' || state === 'waiting') out.push(tunnel)
      else if (state === 'ended') out.push(row)
      else out.push(row, tunnel)
    }
    return out
  }
  const asked_at_ms = Date.now() - 20_000
  const question: HandoverQuestion = {
    id: 7,
    kind: 'session_handover',
    protocol: 'ssh',
    session: 'user-web01',
    target: 'deploy@web01.example.test:2222',
    host_id: K.WEB01,
    conversation: 'conv-dem-0000-4000-8000-000000000001',
    asker: claude,
    purpose: q.get('unseen') === '1' ? `\u202EOnly to read the journal.\n${'\n'.repeat(30)}${'It changes nothing on the server. '.repeat(20)}` : 'The demo-app service fails after the update. I want to read its journal and restart it once I know why.',
    inherits: 'shell',
    share_lines_asked: 50,
    share_lines_max: 1000,
    ...(q.get('outside') === '1' ? { outside: outsideView } : {}),
    asked_at_ms,
    expires_at_ms: asked_at_ms + 300_000,
  }
  /** Copilot CLI asks for the person's web panel (its row says so from the start, with person=1). */
  const webQuestion: HandoverQuestion = {
    id: 8,
    kind: 'session_handover',
    protocol: 'web',
    session: 'user-web01-proxmox',
    target: 'https://web01.example.test:8006/',
    host_id: K.WEB01,
    conversation: 'conv-de2-0000-4000-8000-000000000002',
    asker: { kind: 'agent', id: 'conv-de2', cli: 'copilot', terminal: 'term-agent-2' },
    purpose: 'Check whether the nightly backup job of VM 104 ran.',
    inherits: 'page',
    share_lines_asked: 0,
    share_lines_max: 0,
    asked_at_ms,
    expires_at_ms: asked_at_ms + 300_000,
  }
  /** The readiness check's fixed English sentences, as the core sends them (crates/ssh/src/manager/person.rs). */
  const NOT_READY: Record<string, string> = {
    command_line: 'text on the command line (typed since the last Enter): clear it with Ctrl-U or finish the command, then grant again',
    program_running: 'a program is running (the terminal is not at a free shell prompt)',
    shell: "the shell is not one the agents' tools work with (fish, csh or tcsh?): type bash or sh first, then grant again",
  }
  const outcome = (qn: HandoverQuestion, result: string, reason?: string) =>
    void emit('session-handover-outcome', { id: qn.id, protocol: qn.protocol, session: qn.session, conversation: qn.asker.id, outcome: result, ...(reason ? { reason } : {}) })
  /** As the core sends it: the person's own web session is in the person's pause from the start; a hand-over ends that. */
  const inCustody = (s: SessionRow): SessionRow =>
    s.kind !== 'web' ? s : s.person?.custody === 'with_agent' ? { ...s, state: 'READY', paused: null } : { ...s, state: 'PAUSED', paused: { by: 'operator', since_ms: Date.now() - 60_000 } }
  const setRow = (kind: string, name: string, change: Partial<SessionRow>) => rows.set(rows.get().map((s) => (s.kind === kind && s.name === name ? inCustody({ ...s, ...change }) : s)))
  let opened = 0

  // ---- an attempt that takes its time (connectwait): its question, its answer and its cancel, as the core sends them
  const QUEUES = {
    ssh: { event: 'ssh-prompts', answer: 'prompt_answer' },
    rdp: { event: 'rdp-prompts', answer: 'rdp_prompt_answer' },
    vnc: { event: 'vnc-prompts', answer: 'vnc_prompt_answer' },
    web: { event: 'web-prompts', answer: 'web_prompt_answer' },
  }
  const ENTRA_FAIL: Record<string, string> = {
    entra_conditional_access: 'Microsoft Entra sign-in failed: a Conditional Access or multifactor policy of the organisation refused the sign-in (AADSTS53003)',
    entra_server_error: 'Microsoft Entra sign-in failed: the server refused the sign-in with HRESULT 0x80070001',
  }
  type Waiting = { entra?: string; attempt: string; kind: keyof typeof QUEUES; session: string; done: () => void; stop: () => void }
  let waiting: Waiting | null = null
  const ASKED = 900
  const ask = (w: Waiting, on: boolean) => {
    const base = { id: ASKED, session: w.session, opened_by: 'user', target: '192.0.2.60', purpose: `${w.kind.toUpperCase()} 192.0.2.60` }
    const question = {
      ssh: { ...base, kind: 'password', text: "operator@192.0.2.60's password: ", conversation: null, fingerprint: null, yes_no: false, host_key: false },
      rdp: w.entra ? { ...rdpQuestions.entra, ...base, device_name: w.entra } : { ...base, kind: 'password', fingerprint: 'SHA256:00fake00', known_fingerprint: null, server_name: 'WIN-NEW', account: 'operator', domain: null },
      vnc: { ...base, kind: 'password' },
      web: { ...base, kind: 'certificate', origin: 'https://192.0.2.60', url: 'https://192.0.2.60/', error: 'ERR_CERT_AUTHORITY_INVALID' },
    }[w.kind]
    void emit(QUEUES[w.kind].event, { questions: on ? [question] : [], notices: [] })
  }
  /** The terminal of an SSH login that failed or was stopped, as ssh leaves it. */
  const ended = (session: string) => {
    const tab = workspace.tabs.find((t) => t.person?.name === session)
    if (!tab) return
    tab.session.state.close = { reason: 'exited', exit_code: 255, signal: null }
    tab.session.state.status = 'ended'
  }
  /** What the terminal of a login that waits or fails shows; undefined: the usual sample. */
  const terminalText = (id: string): string | undefined => {
    if (!id.startsWith('term-person-')) return undefined
    if (q.get('connectfail')) return 'ssh: connect to host 192.0.2.60 port 22: Connection refused\r\n'
    return q.get('connectwait') ? '' : undefined
  }
  /** `value` at once, or when the question is answered. An SSH or web command answers at once and its row goes on connecting. */
  function attempted<T>(kind: Waiting['kind'], session: string, args: Record<string, unknown>, value: T): { value: unknown } {
    if (!args.attempt) return { value }
    const attempt = String(args.attempt)
    void emit('user-open-attempt', { attempt, protocol: kind, session })
    if (!q.get('connectwait') && !q.get('connectfail')) return { value }
    const early = kind === 'ssh' || kind === 'web'
    const loggedIn = (yes: boolean) => rows.set(rows.get().map((s) => (s.kind === kind && s.name === session && s.person ? { ...s, person: { ...s.person, logged_in: yes, prompt_seen: yes } } : s)))
    const without = () => rows.set(rows.get().filter((s) => !(s.kind === kind && s.name === session)))
    const later = new Promise<T>((resolve, reject) => {
      const fails = () => {
        without()
        ended(session)
        const entra = q.get('connectfail')!.startsWith('entra_') ? q.get('connectfail')! : null
        if (entra) return reject({ code: 'user_rdp_open_failed', data: { kind: entra, detail: `RDP connection to 192.0.2.60:3389 failed: ${ENTRA_FAIL[entra] ?? 'Microsoft Entra sign-in failed: fake detail'}. Tell the user what failed.` } })
        reject({ code: `user_${kind}_open_failed`, data: { kind: 'connect_failed', detail: `${kind.toUpperCase()} connection to 192.0.2.60:${String(args.port ?? 443)} failed: ${q.get('connectfail') === 'foreign' ? 'refused: another account of this computer listens on that port (bob, user id 1001); nothing was sent to it and no password was asked for. Tell the user which account it is.' : 'connection refused: nothing listens on that port. Tell the user what failed.'}` } })
      }
      const row = rows.get().find((s) => s.kind === kind && s.name === session)
      if (!early) without()
      waiting = {
        attempt, kind, session, entra: args.entra ? String(args.deviceName ?? args.address) : undefined,
        done: () => {
          if (q.get('connectfail')) return fails()
          if (!early && row) rows.set([...rows.get(), row])
          loggedIn(true)
          resolve(value)
        },
        stop: () => {
          without()
          ended(session)
          reject({ code: `user_${kind}_open_failed`, data: { kind: 'cancelled', detail: 'The connection was cancelled.' } })
        },
      }
    })
    if (early) {
      loggedIn(false)
      later.catch(() => {})
    }
    const w = waiting! as Waiting
    if (q.get('connectwait') === 'ask') ask(w, true)
    else if (q.get('connectwait') === 'late') setTimeout(() => waiting === w && ask(w, true), 900)
    else if (!q.get('connectwait'))
      setTimeout(() => {
        if (waiting !== w) return
        waiting = null
        w.done()
      }, 300)
    return { value: early ? value : later }
  }

  /** The attempt ends by itself while its question is open: the question goes, and the command answers (connectfail=1: fails). */
  function endAttemptNow(): void {
    const w = waiting
    if (!w) return
    waiting = null
    ask(w, false)
    w.done()
  }

  /** The login of the SSH attempt that waits (connectwait=slow): the person typed, or it ended in a menu of the server. */
  function loginNow(how: 'typed' | 'menu'): void {
    const change = how === 'menu' ? { state: 'BUSY' as const, no_shell: true, no_shell_shows: 'program' as const } : {}
    rows.set(rows.get().map((s) => (s.kind === 'ssh' && s.name === waiting?.session && s.person ? { ...s, ...change, person: { ...s.person, logged_in: true, prompt_seen: how === 'menu' } } : s)))
  }

  function handle(cmd: string, args: Record<string, unknown>): { value: unknown } | undefined {
    if (waiting && cmd === QUEUES[waiting.kind].answer && args.id === ASKED) {
      const w = waiting
      waiting = null
      // The core answers over the link, so the question goes a moment after the key that answered it.
      setTimeout(() => {
        ask(w, false)
        if (args.choice === 'cancel' || args.choice === 'reject') w.stop()
        else w.done()
      }, 30)
      return { value: null }
    }
    const hostId = String(args.hostId ?? '')
    switch (cmd) {
      case 'host_access':
        if (mode === 'fail') fail('kb_unavailable')
        if (!HOSTS_KNOWN(hostId)) fail('kb_unknown_host')
        return { value: view(hostId, Boolean(args.includeRetired)) }
      case 'kb_access_set': {
        if (q.get('accesserr') === 'secret') fail('kb_access_secret', { detail: 'password-like value' })
        const list = entriesOf(hostId)
        const id = String(args.id ?? (args.protocol === 'web' ? 'panel' : 'main'))
        const fields = ['address', 'port', 'display', 'url', 'product', 'label', 'account', 'domain', 'via', 'kubernetes', 'awsSsm', 'gcpIap', 'azureBastion'] as const
        const stored = (f: string) => ({ awsSsm: 'aws_ssm', gcpIap: 'gcp_iap', azureBastion: 'azure_bastion' })[f] ?? f
        if (q.get('accesserr') === 'way') fail('kb_invalid', { detail: 'azure_bastion must be <bastion group>/<bastion>/<VM group>/<VM>:<port>' })
        const old = list.find((e) => e.protocol === args.protocol && e.id === id)
        // The core's refusals: an address that is needed, and a panel recorded already.
        if (args.address === null && !['web', 'serial'].includes(String(args.protocol))) fail('kb_access_field_needed', { field: 'address', detail: 'fake detail of the core' })
        const same = args.protocol === 'web' && !args.id ? list.find((e) => e.protocol === 'web' && !e.retired && e.url === args.url) : undefined
        if (same) fail('kb_access_entry_exists', { protocol: 'web', entry: same.id, url: same.url, label: same.label })
        const next = entry({ ...(old ?? { protocol: String(args.protocol), id, sources: [] }), retired: false, needs_confirmation: false, winner: 'person' })
        for (const f of fields) if (args[f] !== undefined) (next as unknown as Record<string, unknown>)[stored(f)] = args[f]
        next.sources = [...fields.filter((f) => args[f] != null).map((f) => src(stored(f), 'person', args[f] as string, '2026-12-15', '')), ...(old?.sources ?? [])]
        store.set(hostId, [...list.filter((e) => e !== old), next])
        recordChanged(hostId)
        return { value: next }
      }
      case 'kb_access_confirm': {
        const e = entriesOf(hostId).find((x) => x.protocol === args.protocol && x.id === args.id) ?? fail('kb_access_unknown_entry')
        if (q.get('accessrace') === '1') {
          store.set(hostId, entriesOf(hostId).map((x) => (x === e ? { ...e, via: 'agent@192.0.2.66:22' } : x)))
          return { value: loadWays(hostId, shownCore()).then(() => nextTick()).then(() => e) }
        }
        const mine = e.sources.filter((s) => (args.factIds as string[]).includes(s.fact_id)).map((s) => src(s.field, 'person', s.value, '2026-12-15', ''))
        Object.assign(e, { needs_confirmation: false, sources: [...mine, ...e.sources] })
        e.winner = e.sources.find((s) => s.field === (e.protocol === 'web' ? 'url' : 'port'))?.kind ?? e.winner
        recordChanged(hostId)
        return { value: e }
      }
      case 'kb_access_retire': {
        const e = entriesOf(hostId).find((x) => x.protocol === args.protocol && x.id === args.id) ?? fail('kb_access_unknown_entry')
        e.retired = true
        recordChanged(hostId)
        return { value: e }
      }
      case 'kb_access_delete': {
        const how = q.get('accessdelete')
        const list = entriesOf(hostId)
        if (how === 'fail') fail('kb_error')
        if (how === 'gone') store.set(hostId, list.filter((x) => x.protocol !== args.protocol || x.id !== args.id))
        const e = entriesOf(hostId).find((x) => x.protocol === args.protocol && x.id === args.id) ?? fail('kb_access_unknown_entry')
        if (how === 'back') e.retired = false
        if (!e.retired) fail('kb_access_not_retired')
        store.set(hostId, list.filter((x) => x !== e))
        recordChanged(hostId)
        return { value: { host_id: hostId, protocol: e.protocol, id: e.id, facts: e.sources.length } }
      }
      case 'access_check': {
        const e = entriesOf(hostId).find((x) => x.protocol === args.protocol && x.id === args.id) ?? fail('kb_access_unknown_entry')
        if (e.protocol === 'vnc' && e.via) return { value: { host_id: hostId, protocol: e.protocol, entry: e.id, target: null, checked: false, last_check: null } }
        const target = e.url ?? `${e.address ?? 'web01.example.test'}:${e.port ?? 5900 + (e.display ?? 0)}`
        e.last_check = { status: e.protocol === 'rdp' ? 'no_answer' : 'answers', detail: e.protocol === 'web' ? 'HTTP 200, title: Proxmox Virtual Environment' : e.protocol === 'rdp' ? 'connection refused' : 'SSH-2.0-OpenSSH_9.6p1', date: new Date().toISOString(), target, core: CORE }
        return { value: { host_id: hostId, protocol: e.protocol, entry: e.id, target, checked: true, last_check: e.last_check } }
      }
      case 'access_probe_defaults': {
        if (q.get('probe') === 'fail') fail('kb_invalid', { detail: 'no address' })
        if (q.get('probe') === 'slow') return { value: new Promise(() => {}) }
        if (q.get('probeout') === 'refused') fail('access_probe_no_address', { host_id: hostId })
        if (args.auto && probed.has(hostId)) return { value: { host_id: hostId, core: CORE, auto: true, skipped: true, probe: 'done', probed_at: null, results: [], suggestions: [], outcome: 'skipped' } }
        probed.add(hostId)
        const address = hostId === K.BARE ? '192.0.2.40' : 'mail01.example.test'
        const out = q.get('probeout') as Probed['outcome'] | null
        const found = hostId === K.MAIL01 || out ? [] : [
          { protocol: 'ssh' as const, address, port: 22, id: 'main', detail: 'SSH-2.0-OpenSSH_9.2p1 Debian-2', set: { hostId, protocol: 'ssh', id: 'main', port: 22, basis: 'answered on port 22' } },
          { protocol: 'vnc' as const, address, port: 5900, id: 'main', detail: 'RFB 003.008', set: { hostId, protocol: 'vnc', id: 'main', port: 5900, basis: 'answered on port 5900' } },
        ]
        const r: Probed = {
          host_id: hostId, core: CORE, auto: Boolean(args.auto), skipped: false, probe: 'done', probed_at: new Date().toISOString(),
          results: [{ address, port: 3389, protocol: 'rdp', status: 'no_answer', detail: 'timed out' }],
          suggestions: found,
          outcome: out ?? (found.length ? 'found' : 'nothing_answered'),
        }
        return { value: new Promise((res) => setTimeout(() => res(r), 600)) }
      }
      // Through another core (job-w646.15): the address, never the host id; nothing is stored.
      case 'access_check_target': {
        const target = args.url ? String(args.url) : `${String(args.address ?? 'web01.example.test')}:${String(args.port ?? 5900 + Number(args.display ?? 0))}`
        const web = args.protocol === 'web'
        const last_check = { status: 'answers', detail: web ? 'HTTP 200, title: Proxmox Virtual Environment' : 'SSH-2.0-OpenSSH_9.6p1', date: new Date().toISOString(), target, core: 'deploy@build-01 (core-demo-0002)' }
        return { value: new Promise((res) => setTimeout(() => res({ protocol: args.protocol, target, checked: true, last_check }), 300)) }
      }
      case 'access_probe_target': {
        const address = String((args.addresses as string[] | undefined)?.[0] ?? '192.0.2.40')
        return { value: { core: 'deploy@build-01 (core-demo-0002)', results: [{ address, port: 22, protocol: 'ssh', status: 'answers', detail: 'SSH-2.0-OpenSSH_9.2p1 Debian-2' }] } }
      }
      case 'access_probe_suggest': {
        probed.add(hostId)
        const res = (args.results as { address: string; port: number; protocol: 'ssh' }[]) ?? []
        const suggestions = res.map((x) => ({ protocol: x.protocol, address: x.address, port: x.port, id: 'main', detail: 'SSH-2.0-OpenSSH_9.2p1 Debian-2', set: { hostId, protocol: x.protocol, id: 'main', port: x.port, basis: `answered on port ${x.port} (from ${String(args.core)})` } }))
        return { value: { host_id: hostId, core: CORE, auto: false, skipped: false, probe: 'done', probed_at: new Date().toISOString(), results: res, suggestions } }
      }
      // The person's own sessions (stubs against design 10).
      case 'user_ssh_open': {
        if (q.get('connecterr') === '1') fail('person_session_open')
        const name = `user-${String((args.address as string) ?? 'host').split('.')[0]}${opened++ ? `-${opened}` : ''}`
        rows.set([...rows.get(), { ...personRows()[0], name, target: `${args.account ?? 'operator'}@${args.address}:${args.port}`, account: String(args.account ?? 'operator'), person: person('yours', null, null, (args.hostId as string) ?? null) }])
        return attempted('ssh', name, args, { session: name, terminal: `term-person-${opened}` })
      }
      case 'user_rdp_open':
      case 'user_vnc_open':
      case 'user_web_open': {
        if (q.get('connecterr') === '1') fail('person_session_open')
        if (cmd === 'user_web_open' && q.get('webfail')) fail('user_web_open_failed', { kind: q.get('webfail'), detail: WEB_FAIL[q.get('webfail')!] ?? 'fake detail' })
        const kind = cmd.slice(5, 8) as 'rdp' | 'vnc' | 'web'
        const name = `user-web01-${kind}${opened++ ? `-${opened}` : ''}`
        rows.set([...rows.get(), inCustody({ ...personRows()[kind === 'web' ? 2 : 1], kind, name, person: person('yours', null, null, (args.hostId as string) ?? null), holder: null })])
        if (kind === 'web') return attempted(kind, name, args, { session: name, url: 'https://web01.example.test:8006/', placement: 'core', external: true })
        if (kind === 'rdp') return attempted(kind, name, args, { session: name, target: 'web01.example.test:3389', serverName: 'WEB01', width: 1280, height: 800, certificateFingerprint: null, hostDiffers: false, notes: [] })
        const tunnelled = Boolean(args.via)
        return attempted(kind, name, args, { session: name, target: 'web01.example.test:5901', route: tunnelled ? `ssh tunnel through ${String(args.via)}` : 'direct (not encrypted)', encrypted: tunnelled, serverName: 'build', width: 1280, height: 800, security: 'vnc', notes: [] })
      }
      case 'user_open_cancel': {
        const w = waiting
        if (!w || w.attempt !== args.attempt) return { value: { state: 'finished' } }
        waiting = null
        return {
          value: new Promise((res) =>
            setTimeout(() => {
              ask(w, false)
              w.stop()
              res({ state: 'cancelled' })
            }, 400),
          ),
        }
      }
      case 'web_open_external':
        return { value: { url: 'https://web01.example.test:8006/' } }
      case 'open_in_system_browser':
        return { value: null }
      case 'session_take_back':
        if (!['ssh', 'web', 'rdp', 'vnc'].includes(String(args.kind))) fail('session_failed', { kind: 'unsupported', detail: `Taking back a ${String(args.kind)} session is not supported yet.` })
        setRow(String(args.kind), String(args.name), { person: person('yours', null, null, K.WEB01), holder: null, lease_left_secs: null, paused: null })
        return { value: null }
      case 'sessions_prompts_pending':
        return { value: { questions: asked } }
      case 'sessions_prompt_answer': {
        // The core answers at once; the queue changes and the outcome follows as events.
        if (args.choice === 'refuse' && args.shareLines !== undefined) fail('prompt_answer_kind', { detail: 'shareLines goes only with grant' })
        const i = asked.findIndex((x) => x.id === args.id)
        if (i < 0) fail('prompt_not_found', { detail: `no open question ${String(args.id)}` })
        const qn = asked.splice(i, 1)[0]
        void emit('sessions-prompts', { questions: asked })
        if (qn.kind === 'workspace_connect') return { value: null }
        const err = q.get('handovererr')
        setTimeout(() => {
          if (args.choice === 'grant' && err) {
            setRow(qn.protocol, qn.session, { person: person('yours', null, null, K.WEB01), holder: null })
            outcome(qn, 'not_ready', NOT_READY[err] ?? err)
          } else if (args.choice === 'grant') {
            setRow(qn.protocol, qn.session, { person: person('with_agent', qn.asker, null, K.WEB01), holder: qn.asker })
            outcome(qn, 'granted')
          } else {
            setRow(qn.protocol, qn.session, { person: person('yours', null, null, K.WEB01), holder: null })
            outcome(qn, 'refused')
          }
        }, 120)
        return { value: null }
      }
      default:
        return undefined
    }
  }
  function HOSTS_KNOWN(id: string): boolean {
    return Object.values(HOSTS).includes(id) || kb.systems.some((s) => s.hosts.some((h) => h.host_id === id)) || kb.unassigned.some((h) => h.host_id === id)
  }

  const until = async (fn: () => unknown, ms = 5000) => {
    const end = performance.now() + ms
    while (!fn() && performance.now() < end) await new Promise((r) => setTimeout(r, 30))
  }
  const el = <T extends HTMLElement>(sel: string) => document.querySelector<T>(sel)
  const type = (input: HTMLInputElement | null, v: string) => {
    if (!input) return
    input.value = v
    input.dispatchEvent(new Event('input', { bubbles: true }))
  }

  /** Scrolls the nearest scrolling box of `target` so that it starts at the box's top; the page itself stays put. */
  function scrollToTop(target: Element | null | undefined): void {
    let box = target?.parentElement ?? null
    while (box && !(box.scrollHeight > box.clientHeight + 1 && /(auto|scroll)/.test(getComputedStyle(box).overflowY))) box = box.parentElement
    if (!box || !target) return
    box.scrollTop += target.getBoundingClientRect().top - box.getBoundingClientRect().top
  }

  async function scenario(): Promise<void> {
    if (q.get('person') === '1') {
      rows.set([...rows.get(), ...tunnelled(personRows().map(inCustody))])
      const tab = q.get('persontab')
      if (tab === 'ssh') openPersonView('user-web01', 'web01.example.test', shownCore())
      if (tab === 'rdp') openDesktopTab('user-win-app01', 'rdp', shownCore())
      if (tab === 'web') openDesktopTab('user-web01-proxmox', 'web', shownCore())
      // A view is a tab (job-x3ac): view= is shown after the person's tab, which opening selected.
      const view = q.get('view')
      if (tab && (view === 'audit' || view === 'incidents')) showView(view)
      // Copilot's question for the web panel: on that tab, and in the panel's person rows when no other question is shown.
      if (tab === 'web' || (q.get('panel') === 'sessions' && !q.get('handover'))) {
        asked.push(webQuestion)
        void emit('sessions-prompts', { questions: asked })
        // On its tab the person came from the notification (its Answer), as in handover=answer.
        if (tab === 'web') {
          // The question is on screen here, so its notification goes by itself.
          await until(() => el('[data-testid=toast-handover-answer]') || el('[data-testid=handover]'))
          el<HTMLElement>('[data-testid=toast-handover-answer]')?.click()
        }
      }
      if (q.get('panel') === 'sessions') {
        // The person's rows come after the agents' sessions: the panel is scrolled to the first of them.
        await until(() => el('[data-testid=session-person]'))
        await new Promise((r) => setTimeout(r, 150))
        scrollToTop(el('[data-testid=session-person]')?.closest('[data-testid=session-row]'))
      }
    }
    const connects = q.get('wsask')
    if (connects) {
      asked.push(connectAsk(connects))
      void emit('sessions-prompts', { questions: asked })
      await until(() => el('[data-testid=toast-connect-ask]') || el('[data-testid=connect-ask]'))
      if (q.get('wsaskshow') === '1') el<HTMLElement>('[data-testid=toast-connect-ask-answer]')?.click()
    }
    if (q.get('handover')) {
      asked.push(question)
      void emit('sessions-prompts', { questions: asked })
      await until(() => el('[data-testid=toast-handover]') || el('[data-testid=handover]'))
      if (q.get('handover') === 'answer') el<HTMLElement>('[data-testid=toast-handover-answer]')?.click()
      if (q.get('handovererr')) {
        await until(() => el('[data-testid=handover-grant]:not([aria-disabled=true])'))
        await new Promise((r) => setTimeout(r, 150))
        el<HTMLElement>('[data-testid=handover-grant]')?.click()
        await until(() => el('[data-testid=toast-handover-not-ready]'))
      }
      if (q.get('handover') === 'timeout') {
        asked.splice(asked.indexOf(question), 1)
        void emit('sessions-prompts', { questions: asked })
        setRow(question.protocol, question.session, { person: person('yours', null, null, K.WEB01) })
        outcome(question, 'timed_out')
        await until(() => el('[data-testid=toast-handover-timed-out]'))
      }
    }
    // The ways into the host shown in the Systems view: what the automatic probe found, and the list scrolled into view.
    if (q.get('view') === 'kb') {
      if (q.get('kbsel') === 'bare' && !q.get('probe') && q.get('probeout') !== 'refused') await until(() => el('[data-testid=access-suggestions]') || el('[data-testid=access-probed-nothing]'))
      if (q.get('probeout') === 'refused') {
        await until(() => el('[data-testid=access-probe]'))
        pressInRowMenu(el('.access > .kb-part-head'), 'access-probe')
        await until(() => el('[data-testid=access-probe-problem]'))
      }
      // checkvia=1 (with cores=many): the other core chosen for the checks, and the first entry checked through it.
      if (q.get('checkvia') === '1') {
        await until(() => el('[data-testid=access-via]') && el('[data-testid=access-entry]'))
        const s = el<HTMLSelectElement>('[data-testid=access-via]')!
        const other = [...s.options].find((o) => !o.selected)
        if (other) {
          s.value = other.value
          s.dispatchEvent(new Event('change', { bubbles: true }))
        }
        await nextTick()
        pressInRowMenu(el('[data-testid=access-entry]'), 'access-check-button')
        await until(() => el('[data-testid=access-check-unstored]'))
        scrollToTop(el('[data-testid=access]'))
      }
      const deleting = q.get('accessdelete')
      if (deleting) {
        await until(() => el('[data-testid=access-entry], [data-testid=target-web]'))
        pressInRowMenu(el('.access > .kb-part-head'), 'access-retired-toggle')
        await until(() => el('[data-testid=access-delete]'))
        if (deleting !== 'shown') el('[data-testid=access-delete]')!.click()
        else el('[data-testid=access-delete]')!.closest('li')!.scrollIntoView({ block: 'end' })
      }
      if (q.get('kbscroll') === 'access') {
        await until(() => el('[data-testid=access-entry], [data-testid=target-web]'))
        scrollToTop(el('[data-testid=access], [data-testid=target-web]'))
      }
    }
    const want = q.get('connectserial') ?? q.get('connect') ?? q.get('connectaddr') ?? q.get('ask') ?? (q.get('picker') ? 'any' : null) ?? (q.get('accessdialog') ? 'any' : null)
    if (!want) return
    if (!kb.loaded) await reloadKb()
    await until(() => kb.loaded)
    const connect = q.get('connect')
    if (connect && HOSTS[connect]) {
      openConnect(HOSTS[connect], q.get('connectway'))
      await until(() => el('[data-testid=connect-fields]') || el('[data-testid=connect-none]'))
      if (q.get('connectcore')) {
        await nextTick()
        const s = el<HTMLSelectElement>('[data-testid=connect-core]')
        const opt = s && [...s.options].find((o) => o.textContent?.toLowerCase().includes(q.get('connectcore')!) || o.value.includes(q.get('connectcore')!))
        if (s && opt) {
          s.value = opt.value
          s.dispatchEvent(new Event('change', { bubbles: true }))
        }
      }
      if (q.get('connecterr') === '1') {
        await nextTick()
        el<HTMLElement>('[data-testid=connect-ok]')?.click()
        await until(() => el('[data-testid=connect-problem]'))
      }
      if (q.get('probevia') === '1') {
        await until(() => el('[data-testid=connect-probe-via]'))
        // The automatic probe through the core that lists the host ends first.
        await new Promise((r) => setTimeout(r, 100))
        await until(() => !el('.connect-dialog .access-probing'))
        const s = el<HTMLSelectElement>('[data-testid=connect-probe-via]')!
        const other = [...s.options].find((o) => !o.selected)
        if (other) {
          s.value = other.value
          s.dispatchEvent(new Event('change', { bubbles: true }))
        }
        await nextTick()
        el<HTMLElement>('[data-testid=connect-probe]')?.click()
      }
      if (connect === 'bare' || connect === 'mail01') {
        await new Promise((r) => setTimeout(r, 100))
        await until(() => !el('.connect-dialog .access-probing'))
      }
    }
    const typed = typedAddress(q.get('connectaddr') ?? '')
    if (typed) {
      openConnectAddress(typed)
      await until(() => el('[data-testid=connect-fields]'))
      if (q.get('connectproto')) el<HTMLInputElement>(`[data-testid=connect-protocol][data-protocol=${q.get('connectproto')}] input`)?.click()
      await nextTick()
    }
    if (q.get('connectsign')) {
      await until(() => el('[data-testid=connect-sign-in-way]'))
      el<HTMLInputElement>(`[data-testid=connect-sign-in-way][data-way=${q.get('connectsign')}] input`)?.click()
      await nextTick()
      if (q.get('connectaccount')) type(el('[data-testid=connect-account]'), q.get('connectaccount')!)
      if (q.get('connectdevice')) type(el('[data-testid=connect-device]'), q.get('connectdevice')!)
      await nextTick()
    }
    const way = q.get('webway')
    if (way) {
      await until(() => el('[data-testid=web-way-choice]'))
      el<HTMLInputElement>(`[data-testid=web-way-choice][data-way=${way}] input, input[data-testid=web-way-choice][data-way=${way}]`)?.click()
      await nextTick()
      if (q.get('webwayfill') === '1') {
        for (const [field, value] of Object.entries(WAY_FILL[way] ?? {})) {
          const input = el<HTMLInputElement>(`[data-testid=web-way-${field}]`)
          if (!input) continue
          input.value = value
          input.dispatchEvent(new Event('input', { bubbles: true }))
        }
        await nextTick()
      }
    }
    if (q.get('connectgo')) {
      await new Promise((r) => setTimeout(r, 100))
      // In a small window the button shows a warning that is out of view first, and then waits for a moment.
      const ok = () => el<HTMLElement>('[data-testid=connect-ok]')
      for (let i = 0; i < 6 && ok()?.dataset.step === 'show'; i++) {
        ok()!.click()
        await new Promise((r) => setTimeout(r, 100))
      }
      await until(() => !ok()?.dataset.settling)
      ok()?.click()
      await new Promise((r) => setTimeout(r, 600))
    }
    const ask = q.get('ask')
    if (ask && HOSTS[ask]) {
      openAskAgent(HOSTS[ask])
      await until(() => el('[data-testid=ask-agent-dialog]'))
      await nextTick()
      if (q.get('askto') === 'new') el<HTMLInputElement>('[data-testid=ask-agent-new] input')?.click()
      if (q.get('askempty') === '1') {
        const task = el<HTMLTextAreaElement>('[data-testid=ask-task]')!
        task.value = ''
        task.dispatchEvent(new Event('input', { bubbles: true }))
        await nextTick()
        el<HTMLElement>('[data-testid=ask-ok]')?.click()
        await until(() => el('[data-testid=ask-task-error]'))
      }
      if (q.get('asksend') === '1') {
        await nextTick()
        el<HTMLElement>('[data-testid=ask-ok]')?.click()
        await until(() => !el('[data-testid=ask-agent-dialog]'))
      }
    }
    if (q.get('picker') === '1') {
      connectUi.picker = true
      await until(() => el('[data-testid=picker-query]'))
      if (q.get('pickq')) type(el<HTMLInputElement>('[data-testid=picker-query]'), q.get('pickq')!)
    }
    const dlg = q.get('accessdialog')
    if (dlg) {
      const hostId = kb.selected?.kind === 'host' ? kb.selected.id : K.WEB01
      const edit = dlg === 'edit' ? (entriesOf(hostId).find((e) => e.protocol === (q.get('accessproto') ?? 'ssh')) ?? null) : null
      openEntryDialog(hostId, dlg === 'add' ? ((q.get('accessproto') as 'ssh') ?? null) : null, edit)
      await until(() => el('[data-testid=access-entry-dialog]'))
      const way = q.get('webway')
      if (way) {
        el<HTMLInputElement>(`[data-testid=web-way-choice][data-way=${way}] input`)?.click()
        await nextTick()
      }
      if (q.get('webwayfill') === '1' && way) {
        type(el<HTMLInputElement>('[data-testid=access-entry-url]'), 'https://admin.example.test:8006/')
        for (const [field, value] of Object.entries(WAY_FILL[way] ?? {})) if (el(`[data-testid=web-way-${field}]`)) type(el<HTMLInputElement>(`[data-testid=web-way-${field}]`), value)
      }
      const err = q.get('accesserr')
      if (err === 'way' || err === 'empty') {
        // way: the core refuses the tunnel; empty: a saved product cleared, or nothing entered in a new entry.
        type(el<HTMLInputElement>('[data-testid=access-entry-product]'), '')
        el<HTMLElement>('[data-testid=access-entry-save]')?.click()
        await until(() => el('[data-testid=access-entry-problem], .access-entry-dialog [aria-invalid=true]'))
      }
      if (err === 'exists' || err === 'needed') {
        // exists: the address of a panel recorded already; needed: the saved address cleared.
        type(el<HTMLInputElement>(`[data-testid=access-entry-${err === 'exists' ? 'url' : 'address'}]`), err === 'exists' ? 'https://panel.example.test/' : '')
        el<HTMLElement>('[data-testid=access-entry-save]')?.click()
        await until(() => el('[data-testid=access-entry-problem], .access-entry-dialog [aria-invalid=true]'))
      }
      if (err === 'invalid') {
        type(el<HTMLInputElement>('[data-testid=access-entry-port]'), '70000')
        el<HTMLElement>('[data-testid=access-entry-save]')?.click()
        await until(() => el('.access-entry-dialog [aria-invalid=true]'))
      }
      if (err === 'secret') {
        type(el<HTMLInputElement>('[data-testid=access-entry-port]'), '22')
        type(el<HTMLInputElement>('[data-testid=access-entry-label]'), 'fake-token-not-a-secret')
        el<HTMLElement>('[data-testid=access-entry-save]')?.click()
        await until(() => el('[data-testid=access-entry-problem]'))
      }
    }
  }

  return { handle, scenario, terminalText, endAttemptNow, loginNow }
}
