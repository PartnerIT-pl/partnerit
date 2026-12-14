// PREVIEW-ONLY: fake data for the development preview (preview.html). Hosts are under example.test, names and hashes
// are visibly fake, and nothing here is a credential. scripts/check-no-preview.mjs fails the build if the marker
// `PREVIEW-ONLY` or these values reach dist/.
import type { DisplayView,
  AgentCliState,
  AgentEnded,
  AgentView,
  AppState,
  AuditFacets,
  CoreRow,
  CoresView,
  AuditRecord,
  HoldView,
  Incident,
  PromptsView,
  Question,
  RdpQuestion,
  SessionRow,
  SshLinkQuestion,
  SyncView,
  VncQuestion,
  WebQuestion,
} from '../api'

export const ACCOUNT = 'fake-user-0001'
/** Display names of the account near the server's limit of about 80 characters (job-e9n): one in words, and one
 *  without a space, the way an address used as a name comes. The default account has no name and shows its id. */
export const ACCOUNT_NAMES: Record<string, string> = {
  long: 'Demo Administrator with a Deliberately Long Display Name, Infrastructure Operations',
  longword: 'demo.administrator.with.a.deliberately.long.display.name@operations.example.test',
}
const now = Date.now()
const iso = (msAgo: number) => new Date(now - msAgo).toISOString()

export function appState(screen: AppState['screen'], extra: Partial<AppState> = {}): AppState {
  return {
    screen,
    dev_no_login: false,
    work_mode: { value: 'server', source: 'file', editable: true, error: null },
    account: screen === 'workspace' ? { id: ACCOUNT, roles: ['admin', 'operator'] } : null,
    notice: null,
    status: null,
    work_paused: false,
    login_waiting: false,
    login_error: null,
    server: { url: 'https://partnerit.example.test', source: 'file', error: null, editable: true },
    persistent_store: true,
    core:
      screen === 'workspace' || screen === 'login'
        ? { state: 'linked', instance: 'core-demo-0001', host: 'workstation', account: 'operator', outlives_logout: true, paired: false, key_changes: 0 }
        : screen === 'starting'
          ? { state: 'connecting' }
          : { state: 'none' },
    active_core: screen === 'core_setup' ? null : 'local',
    ...extra,
  }
}

export const agents: AgentView[] = [
  { terminal: 'term-agent-1', conversation: 'conv-demo-0001', cli: 'claude', directory: '~/projects/demo-site', current_directory: '~/projects/demo-site', guard: 'guarded', waiting_for_prompt: false, hooks: true, tools: true, ended: false, used: ['tmux_ssh_connect', 'tmux_ssh_run'], launch_warnings: [] },
  { terminal: 'term-agent-2', conversation: 'conv-demo-0002', cli: 'copilot', directory: '~/projects/demo-infra', current_directory: '~/projects/demo-infra', guard: 'not_guarded', waiting_for_prompt: false, hooks: false, tools: true, ended: false, used: [], launch_warnings: [] },
]

/** An interactive Copilot CLI launch before the user's first prompt (job-ir5): the guard check has not started. */
export const waitingCopilot: Partial<AgentView> = { guard: 'checking', waiting_for_prompt: true, hooks: false, tools: true }

/** What a launch's preparation reported and went on despite (job-3o6): English texts with paths, as the backend sends. */
export const LAUNCH_WARNINGS = [
  'the project settings file /home/fake-user/projects/demo-site/.claude/settings.json could not be read, so its plugins are not turned off; Claude Code may load them',
  'the project MCP file /home/fake-user/projects/demo-site/.mcp.json could not be read, so its servers are not turned off; Claude Code may load them',
]

/** A long directory an agent moved to with its CLI's `/cd` (job-gpf): the bar must cut it cleanly. */
export const MOVED_DIRECTORY = '/home/fake-user/projects/customers/demo-shop/infrastructure/environments/production/demo-site-frontend'

/** How the agent of the preview's Claude Code tab ends by itself (the `agent_ended` payload without the launch). */
export const agentEnds: Record<string, Pick<AgentEnded, 'reason' | 'exit_code' | 'signal'>> = {
  clean: { reason: 'exited', exit_code: 0, signal: null },
  failed: { reason: 'exited', exit_code: 3, signal: null },
  signal: { reason: 'killed', exit_code: null, signal: 9 },
  lost: { reason: 'connection_lost', exit_code: null, signal: null },
  gone: { reason: 'gone', exit_code: null, signal: null },
}

export const sessions: SessionRow[] = [
  {
    kind: 'ssh', name: 'ssh-1', target: 'demo-admin@web-01.example.test:22', host: 'web-01.example.test', systems: ['Demo shop', 'Demo billing'], system_assigned: true,
    account: 'demo-admin', phase: 'ready', state: 'BUSY',
    holder: { kind: 'agent', id: 'conv-dem', cli: 'claude', terminal: 'term-agent-1' }, lease_left_secs: 540, paused: null,
    jobs: [{ id: 'job-1', command: 'tail -f /var/log/demo-app/access.log', state: 'running', started_ms: now - 180_000 }],
    last_command: { kind: 'run', text: 'systemctl status demo-app', at_ms: now - 40_000, exit_code: 0, state: 'ok', conversation: 'conv-demo-0001' },
  },
  {
    kind: 'ssh', name: 'ssh-2', target: 'demo-admin@db-01.example.test:2222', host: 'db-01.example.test', systems: [], system_assigned: false,
    account: 'demo-admin', phase: 'ready', state: 'READY', holder: null, lease_left_secs: null,
    paused: { by: ACCOUNT, since_ms: now - 60_000 }, jobs: [],
    last_command: { kind: 'run', text: 'df -h /var/lib/demo-db', at_ms: now - 300_000, exit_code: 1, state: 'failed', conversation: null },
  },
  // RDP sessions (work package 2.3): one an agent works in, one the user has taken control of. The first shares no
  // name with an SSH row; the second does on purpose (`ssh-2`), as `ai-<host>` names may: rows are keyed by kind too.
  {
    kind: 'rdp', name: 'ai-win-app01', target: 'win-app01.example.test:3389', host: 'WIN-APP01', systems: ['Demo shop'], system_assigned: true,
    account: 'EXAMPLE\\demo-admin', phase: 'ready', state: 'READY',
    holder: { kind: 'agent', id: 'conv-dem', cli: 'claude', terminal: 'term-agent-1' }, lease_left_secs: 600, paused: null,
    jobs: [], last_command: null, desktop: { width: 1280, height: 800 },
  },
  {
    kind: 'rdp', name: 'ssh-2', target: '192.0.2.40:3389', host: 'WIN-DB02', systems: [], system_assigned: false,
    account: 'demo-admin', phase: 'ready', state: 'PAUSED',
    holder: { kind: 'agent', id: 'conv-de2', cli: 'copilot', terminal: 'term-agent-2' }, lease_left_secs: 420,
    paused: { by: ACCOUNT, since_ms: now - 120_000 }, jobs: [], last_command: null, desktop: { width: 1024, height: 768 },
  },
  // VNC sessions (work package 3.3). One through an SSH tunnel (its tunnel row has the same name and comes first, as it
  // may: the tunnel is up before the password question is answered); one direct to a loopback port, on a server without
  // a password (both warnings); and a tunnel whose VNC session is not there yet (its password question is open).
  {
    kind: 'tunnel', name: 'ai-build-01-vnc-5901', target: 'demo-admin@build-01.example.test:22', host: 'build-01.example.test', systems: [], system_assigned: false,
    account: 'demo-admin', phase: 'ready', state: 'OPEN', holder: null, lease_left_secs: null, paused: null, jobs: [], last_command: null,
    tunnel: { local: '/run/user/1000/partnerit/askpass/tunnel-1298517-1.sock', remote: 'localhost:5901' },
  },
  {
    kind: 'vnc', name: 'ai-build-01-vnc-5901', target: 'localhost:5901', host: 'build-01:1 (demo-admin)', systems: [], system_assigned: false,
    account: '', phase: 'ready', state: 'READY',
    holder: { kind: 'agent', id: 'conv-dem', cli: 'claude', terminal: 'term-agent-1' }, lease_left_secs: 480, paused: null,
    jobs: [], last_command: null, desktop: { width: 1024, height: 768 },
    vnc: { tunnelled: true, via: 'demo-admin@build-01.example.test:22', security: 'VNC authentication' },
  },
  {
    kind: 'vnc', name: 'ai-127-0-0-1-vnc-5902', target: '127.0.0.1:5902', host: '127.0.0.1', systems: [], system_assigned: false,
    account: '', phase: 'ready', state: 'READY', holder: null, lease_left_secs: null, paused: null,
    jobs: [], last_command: null, desktop: { width: 800, height: 600 },
    vnc: { tunnelled: false, via: null, security: 'None' },
  },
  {
    kind: 'tunnel', name: 'ai-gate-01-vnc-5900', target: 'demo-admin@gate-01.example.test:22', host: 'gate-01.example.test', systems: [], system_assigned: false,
    account: 'demo-admin', phase: 'ready', state: 'OPEN', holder: null, lease_left_secs: null, paused: null, jobs: [], last_command: null,
    tunnel: { local: '/run/user/1000/partnerit/askpass/tunnel-1298517-2.sock', remote: 'localhost:5900' },
  },
]

/** The VNC questions of the preview (`dialog=vnc-password|vnc-via|vnc-apple`). */
export const vncQuestions: Record<string, VncQuestion> = {
  password: { id: 41, kind: 'password', session: 'ai-127-0-0-1-vnc-5901', purpose: 'VNC 127.0.0.1:5901', target: '127.0.0.1:5901', account: null, via: null },
  via: {
    id: 42, kind: 'password', session: 'ai-gate-01-vnc-5900', purpose: 'VNC localhost:5900 through demo-admin@gate-01.example.test:22', target: 'localhost:5900',
    account: null, via: 'demo-admin@gate-01.example.test:22',
  },
  apple: {
    id: 43, kind: 'apple_account', session: 'ai-mac-01-vnc-5900', purpose: 'VNC localhost:5900 through demo-admin@mac-01.example.test:22', target: 'localhost:5900',
    account: 'demo-admin', via: 'demo-admin@mac-01.example.test:22',
  },
}

/** Text an agent typed into a terminal on a VNC desktop, held for approval. */
export const holdVnc: HoldView = {
  id: 'hold-demo-vnc',
  command: 'sudo systemctl restart demo-build-agent',
  origin: { kind: 'vnc', session: 'ai-build-01-vnc-5901', target: 'localhost:5901' },
  forced: false,
  measuring: false,
  summary: '',
  remaining_ms: 2 * 60_000 + 15_000,
  sections: [
    { title: 'sudo systemctl restart demo-build-agent', server: 'build-01.example.test', outcome: { kind: 'unmeasured', action: 'other', labels: '' }, summary: '', items: [], more: 0, notes: [{ kind: 'no_rule', text: '' }] },
  ],
}

/** The RDP questions of the preview (`dialog=rdp-unknown|rdp-changed|rdp-password`). Fingerprints are visibly fake. */
export const rdpQuestions: Record<string, RdpQuestion> = {
  unknown: {
    id: 31, kind: 'certificate_unknown', session: 'ai-win-app01', purpose: 'RDP demo-admin@win-app01.example.test:3389', target: 'win-app01.example.test:3389',
    fingerprint: 'SHA256:FAKE00certificate00FAKE00certificate00FAKE00certificate00FAKE0000', known_fingerprint: null, server_name: 'WIN-APP01', account: null, domain: null,
  },
  changed: {
    id: 32, kind: 'certificate_changed', session: 'ai-win-app01', purpose: 'RDP demo-admin@win-app01.example.test:3389', target: 'win-app01.example.test:3389',
    fingerprint: 'SHA256:FAKE11presented11FAKE11presented11FAKE11presented11FAKE11presented',
    known_fingerprint: 'SHA256:FAKE22trusted2222FAKE22trusted2222FAKE22trusted2222FAKE22trusted22', server_name: 'WIN-APP01', account: null, domain: null,
  },
  password: {
    id: 33, kind: 'password', session: 'ai-win-app01', purpose: 'RDP demo-admin@win-app01.example.test:3389', target: 'win-app01.example.test:3389',
    fingerprint: 'SHA256:FAKE00certificate00FAKE00certificate00FAKE00certificate00FAKE0000', known_fingerprint: null, server_name: 'WIN-APP01',
    account: 'demo-admin', domain: 'EXAMPLE',
  },
}

/** A command an agent typed into an RDP session's PowerShell worker, held for approval. */
export const holdRdp: HoldView = {
  id: 'hold-demo-rdp',
  command: 'Remove-Item -Recurse -Force C:\\inetpub\\demo-app\\releases\\2026-11-*',
  origin: { kind: 'rdp', session: 'ai-win-app01', target: 'win-app01.example.test:3389' },
  forced: false,
  measuring: false,
  summary: '',
  remaining_ms: 3 * 60_000 + 40_000,
  sections: [
    { title: 'Remove-Item -Recurse -Force C:\\inetpub\\demo-app\\releases\\2026-11-*', server: 'WIN-APP01', outcome: { kind: 'unmeasured', action: 'other', labels: '' }, summary: '', items: [], more: 0, notes: [{ kind: 'no_rule', text: '' }] },
  ],
}

export const hold: HoldView = {
  id: 'hold-demo-1',
  command: 'rm -rf /srv/demo-app/releases/2026-11-*',
  origin: { kind: 'ssh', session: 'ssh-1', target: 'demo-admin@web-01.example.test:22' },
  forced: false,
  measuring: false,
  summary: '',
  remaining_ms: 4 * 60_000 + 12_000,
  sections: [
    {
      title: 'rm -rf /srv/demo-app/releases/2026-11-*',
      server: 'web-01.example.test',
      outcome: { kind: 'remove_files', files: 1284, bytes: 327_155_712 },
      summary: '',
      items: ['/srv/demo-app/releases/2026-11-02', '/srv/demo-app/releases/2026-11-09', '/srv/demo-app/releases/2026-11-16'],
      more: 2,
      notes: [],
    },
  ],
}

/** What the application answers in the standalone work mode: no synchronisation at all. */
const syncDisabled: SyncView = { state: 'disabled', halt: null, pending: 0, streams: [], last_success_ms: null, problems: [], warnings: [] }

export const sync = (state: SyncView['state']): SyncView => (state === 'disabled' ? syncDisabled : syncOf(state))

const syncOf = (state: SyncView['state']): SyncView => ({
  state,
  halt: null,
  pending: state === 'up_to_date' ? 0 : 37,
  streams: [
    { stream: 'audit', queued: 1840, acked: state === 'up_to_date' ? 1840 : 1810, pending: state === 'up_to_date' ? 0 : 30, blocked: false },
    { stream: 'incidents', queued: 12, acked: state === 'up_to_date' ? 12 : 5, pending: state === 'up_to_date' ? 0 : 7, blocked: false },
    { stream: 'beads', queued: 0, acked: 0, pending: 0, blocked: false },
    { stream: 'kb', queued: 214, acked: 214, pending: 0, blocked: false },
    { stream: 'registry', queued: 9, acked: 9, pending: 0, blocked: state === 'problem' },
  ],
  last_success_ms: now - 6 * 60_000,
  problems: state === 'problem' ? [{ kind: 'server_error', stream: 'audit', detail: 'HTTP 503 from the fake server' }] : [],
  warnings: [],
})

export const questions: Record<string, Question> = {
  password: { id: 11, kind: 'password', text: "demo-admin@web-01.example.test's password:", session: 'ssh-1', purpose: 'connect to web-01.example.test:22', fingerprint: null, yes_no: false, host_key: false },
  passphrase: { id: 12, kind: 'passphrase', text: "Enter passphrase for key '/home/fake-user/.ssh/id_demo':", session: 'ssh-1', purpose: 'connect to web-01.example.test:22', fingerprint: null, yes_no: false, host_key: false },
  code: { id: 13, kind: 'keyboard_interactive', text: 'Verification code:', session: 'ssh-1', purpose: 'connect to web-01.example.test:22', fingerprint: null, yes_no: false, host_key: false },
  su: { id: 14, kind: 'su_password', text: 'Password:', session: 'ssh-1', purpose: 'su - root to restart demo-app', fingerprint: null, yes_no: false, host_key: false },
  hostkey: {
    id: 15, kind: 'host_key_unknown', text: "The authenticity of host 'db-01.example.test (192.0.2.15)' can't be established.\nAre you sure you want to continue connecting (yes/no)?",
    session: 'ssh-3', purpose: 'connect to db-01.example.test:2222', fingerprint: 'SHA256:FAKEfingerprintFAKEfingerprintFAKE0000000', yes_no: true, host_key: true,
  },
}

/** A second hold, for the checks with two commands waiting. */
export const hold2: HoldView = {
  id: 'hold-demo-2',
  command: 'systemctl restart demo-db && rm -rf /var/tmp/demo-db-dump',
  origin: { kind: 'local', directory: '~/projects/demo-infra' },
  forced: false,
  measuring: false,
  summary: '',
  remaining_ms: 48_000,
  sections: [
    { title: 'systemctl restart demo-db', server: null, outcome: { kind: 'unmeasured', action: 'other', labels: '' }, summary: '', items: [], more: 0, notes: [{ kind: 'no_rule', text: '' }] },
    { title: 'rm -rf /var/tmp/demo-db-dump', server: null, outcome: { kind: 'remove_files', files: 3, bytes: 52_428_800 }, summary: '', items: ['/var/tmp/demo-db-dump'], more: 0, notes: [] },
  ],
}

/** The long error of an agent start that the application may return (English, not translated). */
export const AGENT_START_ERROR =
  'the hook helper /opt/partnerit/helpers/partnerit-hook-bridge speaks hook protocol 3, but the application 0.1.0 expects protocol 4.\n' +
  'Reinstall the application, or rebuild the helpers together with it (partnerit-app/tests/e2e-window.sh builds both).'

export const prompts = (kind: string | null): PromptsView => ({
  questions: kind && questions[kind] ? [questions[kind]] : [],
  notices: [],
})

export const notices: PromptsView = {
  questions: [],
  notices: [{ id: 21, text: 'Confirm user presence for key ED25519-SK SHA256:FAKEkeyFAKEkey', session: 'ssh-1', purpose: 'connect to web-01.example.test:22' }],
}

// ---- audit

const KINDS = ['session_opened', 'tool_call_started', 'ssh_command_sent', 'ssh_command_result', 'approval_requested', 'ssh_command_blocked', 'secret_detected', 'ssh_connect_failed', 'ssh_su', 'tool_call_finished']

/** Records of an agent launch among the newest: it moved, ended by itself, another one was ended with its tab, and one
 *  launch went on despite warnings. */
const AGENT_RECORDS: Record<number, { kind: string; data: Record<string, unknown> }> = {
  159: { kind: 'agent_stopped', data: { cli: 'claude', guarded: true, ended_by: 'program_ended', reason: 'exited', exit_code: 3, signal: null } },
  157: { kind: 'agent_directory_changed', data: { cli: 'claude', directory: '/home/fake-user/projects/demo-infra', previous: '/home/fake-user/projects/demo-site' } },
  153: { kind: 'agent_launch_warnings', data: { cli: 'claude', warnings: LAUNCH_WARNINGS } },
  155: { kind: 'agent_stopped', data: { cli: 'claude', guarded: true, ended_by: 'tab_closed', reason: 'killed', exit_code: null, signal: 9 } },
}

function record(seq: number): AuditRecord {
  const special = AGENT_RECORDS[seq]
  const kind = special?.kind ?? KINDS[seq % KINDS.length]
  const data: Record<string, unknown> = special ? { ...special.data } : { session: seq % 3 ? 'ssh-1' : 'ssh-2' }
  if (kind === 'tool_call_started') Object.assign(data, { tool: 'tmux_ssh_run', arguments_summary: `systemctl status demo-app --no-pager # ${seq}` })
  if (kind === 'ssh_command_sent') Object.assign(data, { command: 'journalctl -u demo-app -n 50' })
  if (kind === 'ssh_command_result') Object.assign(data, { exit_code: seq % 4 ? 0 : 3 })
  if (kind === 'approval_requested') Object.assign(data, { command: 'rm -rf /srv/demo-app/releases/2026-11-*', outcome: 'held' })
  if (kind === 'ssh_command_blocked') Object.assign(data, { rule: 'secret_in_command', send: false, category: 'secret' })
  if (kind === 'secret_detected') Object.assign(data, { rule: 'github_token', route: 'command', reached: { model: 'no', host: 'no', disk: 'no' } })
  if (kind === 'ssh_connect_failed') Object.assign(data, { target: 'demo-admin@db-01.example.test', port: 2222, reason: seq % 2 ? 'password_change_required' : 'authentication_failed', questions: 3, last_line: '' })
  if (kind === 'ssh_su') Object.assign(data, { account: 'root', host: 'web-01.example.test', purpose: 'restart demo-app', outcome: seq % 20 === 18 ? 'no_shell' : 'ok' })
  if (kind === 'tool_call_finished') Object.assign(data, { tool: 'tmux_ssh_run', call_id: `call-${seq}`, outcome: seq % 3 ? { status: 'ok' } : { status: 'error', code: 'session_ended' }, duration_ms: 412, output_bytes: 1830 })
  return {
    v: 1, seq, prev: `fakehash${String(seq - 1).padStart(4, '0')}`, ts: iso((200 - seq) * 47_000), device: 'device-fake-01', user: ACCOUNT,
    conversation: seq % 2 ? 'conv-demo-0001' : null, system: special ? null : 'Demo shop', host: special ? null : 'web-01.example.test', session: special ? null : String(data.session), kind, data,
    hash: `fakehash${String(seq).padStart(4, '0')}`,
  }
}

export const auditRecords: AuditRecord[] = Array.from({ length: 160 }, (_, i) => record(160 - i))

export const auditFacets: AuditFacets = {
  head_seq: 160,
  conversations: [{ id: 'conv-demo-0001', cli: 'claude', first: iso(9_000_000), last: iso(60_000), records: 80 }],
  sessions: [
    { name: 'ssh-1', named: true, keys: ['ssh-0000000000a1'] },
    { name: 'ssh-2', named: true, keys: ['ssh-0000000000a2'] },
  ],
  kinds: KINDS.map((kind) => ({ kind, count: 16 })),
}

// ---- incidents

export const incidents: Incident[] = [
  // Not a detection: an output of an agent's own tool that was too large to check.
  {
    id: 'inc-demo-0003', who: { user: ACCOUNT, conversation: 'conv-demo-0002' }, where: { system: null, host: null, session: null },
    detected_at: iso(30_000), route: 'copilot_tool', rule: 'hook.unchecked.too-large', secret_type: 'unchecked', marker: null,
    location: { origin: { kind: 'hook', event: 'PostToolUse', cli: 'copilot' }, field: null, line: null, offset: null },
    reached: { model: 'unknown', host: 'no', disk: 'no' }, state: { state: 'open' }, occurrences: 1, cli: 'copilot',
  },
  {
    id: 'inc-demo-0002', who: { user: ACCOUNT, conversation: 'conv-demo-0001' }, where: { system: 'Demo shop', host: 'web-01.example.test', session: 'ssh-1' },
    detected_at: iso(120_000), route: 'tool_result', rule: 'aws_access_key', secret_type: 'aws', marker: '[REDACTED:aws_access_key]',
    location: { origin: { kind: 'tool_call', tool: 'tmux_ssh_run', call_id: 'call-fake-2' }, field: 'output', line: 12, offset: 4 },
    reached: { model: 'no', host: 'yes', disk: 'no' }, state: { state: 'open' }, occurrences: 2, cli: 'claude',
  },
  {
    id: 'inc-demo-0001', who: { user: ACCOUNT, conversation: 'conv-demo-0001' }, where: { system: 'Demo shop', host: 'web-01.example.test', session: 'ssh-1' },
    detected_at: iso(3_600_000), route: 'command', rule: 'github_token', secret_type: 'github', marker: null,
    location: { origin: { kind: 'tool_call', tool: 'tmux_ssh_run', call_id: 'call-fake-1' }, field: 'command', line: null, offset: null },
    reached: { model: 'yes', host: 'no', disk: 'no' }, state: { state: 'confirmed', by: ACCOUNT, at: iso(3_000_000) }, occurrences: 1, cli: 'claude',
  },
]

/** Fake terminal output, so the screenshots show what a terminal looks like. */
export const SHELL_OUTPUT = [
  '\x1b[1;32mfake-user@workstation\x1b[0m:\x1b[1;34m~/projects/demo-site\x1b[0m$ git status --short',
  ' \x1b[31mM\x1b[0m src/pages/index.vue',
  ' \x1b[31mM\x1b[0m src/components/Cart.vue',
  '\x1b[32m??\x1b[0m src/components/Checkout.vue',
  '\x1b[1;32mfake-user@workstation\x1b[0m:\x1b[1;34m~/projects/demo-site\x1b[0m$ ls -la',
  'total 48',
  'drwxr-xr-x  7 fake-user fake-user 4096 Dec  8 09:12 \x1b[1;34m.\x1b[0m',
  'drwxr-xr-x 12 fake-user fake-user 4096 Dec  7 17:40 \x1b[1;34m..\x1b[0m',
  '-rw-r--r--  1 fake-user fake-user  612 Dec  8 09:01 package.json',
  'drwxr-xr-x  5 fake-user fake-user 4096 Dec  8 09:12 \x1b[1;34msrc\x1b[0m',
  '-rwxr-xr-x  1 fake-user fake-user  220 Dec  2 11:05 \x1b[1;32mdeploy.sh\x1b[0m',
  '\x1b[33mwarning:\x1b[0m 2 files changed since the last deploy',
  // 24-bit colour (SGR 38;2), as the agent CLIs print it: the terminal paints it through the path that once set a style
  // attribute, which the window's CSP blocks (vite.config.ts); the preview fails on such a violation.
  '\x1b[38;2;64;160;43m✓\x1b[0m lint passed, \x1b[38;2;64;160;43m0\x1b[0m problems',
  '\x1b[1;32mfake-user@workstation\x1b[0m:\x1b[1;34m~/projects/demo-site\x1b[0m$ ',
].join('\r\n')

/** The screen of a view of a session: its prompt names the session's own host, as the banner over it does. */
export const viewOutput = (host: string): string => {
  const short = /^[\d.]+$/.test(host) ? host : host.split(/[.:\s]/)[0] || 'host'
  return [
    `demo-admin@${short}:~$ systemctl status demo-app --no-pager`,
    '\x1b[1;32m●\x1b[0m demo-app.service - Demo application',
    '     Loaded: loaded (/etc/systemd/system/demo-app.service; enabled)',
    '     Active: \x1b[1;32mactive (running)\x1b[0m since Mon 2026-12-08 08:02:11 UTC; 1h 10min ago',
    '   Main PID: 4242 (node)',
    `demo-admin@${short}:~$ `,
  ].join('\r\n')
}

/** What a crashed agent leaves on its screen (made up; no real CLI prints this). */
export const AGENT_LAST_SCREEN = [
  '',
  '\x1b[31mdemo-cli: the connection to the model was closed (fake error for the preview)\x1b[0m',
  '    at stream (fake-frame-1)',
  '    at conversation (fake-frame-2)',
  'demo-cli ended.',
  '',
].join('\r\n')

// ---- web sessions (stage 8): the agent's browser on a fake admin console under example.test.

/** The web session of the preview: an agent checks the users of a fake admin console. */
export const WEB_NAME = 'ai-web-admin-example-test'
export const webRow: SessionRow = {
  kind: 'web', name: WEB_NAME, target: 'https://admin.example.test', host: 'admin.example.test', systems: [], system_assigned: false,
  account: '', phase: 'ready', state: 'READY',
  holder: { kind: 'agent', id: 'conv-dem', cli: 'claude', terminal: 'term-agent-1' }, lease_left_secs: 600, paused: null,
  jobs: [], last_command: null, desktop: { width: 1280, height: 800 },
  web: {
    origin: 'https://admin.example.test',
    url: 'https://admin.example.test/users',
    title: 'Users · Demo admin console',
    purpose: 'Check which accounts still have the operator role',
    tabs: [{ tab: 'tab-demo-1', url: 'https://admin.example.test/users', title: 'Users · Demo admin console', current: true }],
    dialog: null,
    placement: 'core',
  },
}

/** More tabs of the same session (`desktop=web-tabs`): the page opened a report and the help in tabs of their own. */
export const webMoreTabs = [
  { tab: 'tab-demo-2', url: 'https://admin.example.test/reports/roles', title: 'Role report for the last 90 days · Demo admin console', current: false },
  { tab: 'tab-demo-3', url: 'https://docs.example.test/admin/roles', title: 'Roles and permissions · Demo documentation', current: false },
]

/** The script dialogs of the page (`desktop=web-dialog|web-prompt`). */
export const webDialogs = {
  confirm: { kind: 'confirm', message: 'Remove the operator role from demo-user-0007?', default_prompt: '' },
  prompt: { kind: 'prompt', message: 'Reason for the change (kept in the console log):', default_prompt: 'quarterly review' },
}

/** The options of the page's "Role" drop-down (`desktop=web-select`). */
export const webOptions = [
  { index: 0, label: 'Any role', value: '', selected: false, disabled: false },
  { index: 1, label: 'Administrator', value: 'admin', selected: false, disabled: false },
  { index: 2, label: 'Operator', value: 'operator', selected: true, disabled: false },
  { index: 3, label: 'Auditor', value: 'auditor', selected: false, disabled: false },
  { index: 4, label: 'Read-only (retired)', value: 'readonly', selected: false, disabled: true },
  { index: 5, label: 'Service account', value: 'service', selected: false, disabled: false },
]

const WEB_PURPOSE = 'Check which accounts still have the operator role'

/** The questions of web sessions (`dialog=web-<key>`). Fingerprints are visibly fake. */
export const webQuestions: Record<string, WebQuestion> = {
  origin: {
    id: 51, kind: 'origin', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://sso.example.test',
    url: 'https://sso.example.test/login', cause: 'redirect', top_level: true, redirect: true,
  },
  'origin-agent': {
    id: 52, kind: 'origin', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://status.example.test:8443',
    url: 'https://status.example.test:8443/incidents/current', cause: 'api', top_level: true,
  },
  certificate: {
    id: 53, kind: 'certificate', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://admin.example.test', url: 'https://admin.example.test/users',
    error: 'ERR_CERT_AUTHORITY_INVALID', fingerprint: 'SHA256:FAKE33webcert333FAKE33webcert333FAKE33webcert333FAKE33webcert33',
  },
  'certificate-changed': {
    id: 54, kind: 'certificate', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://admin.example.test', url: 'https://admin.example.test/users',
    error: 'ERR_CERT_AUTHORITY_INVALID', fingerprint: 'SHA256:FAKE44presented44FAKE44presented44FAKE44presented44FAKE44present',
    known_fingerprint: 'SHA256:FAKE55trusted5555FAKE55trusted5555FAKE55trusted5555FAKE55trusted55',
  },
  password: {
    id: 55, kind: 'secret', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://sso.example.test', secret_kind: 'password',
    field_role: 'textbox', field_name: 'Password', reference: 'e14',
  },
  code: {
    id: 56, kind: 'secret', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://sso.example.test', secret_kind: 'one-time-code',
    field_role: 'textbox', field_name: 'Verification code from your authenticator app', reference: 'e19',
  },
  auth: {
    id: 57, kind: 'auth', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'http://legacy.example.test:8080', url: 'http://legacy.example.test:8080/status',
    realm: 'Legacy monitoring', scheme: 'basic', proxy: false,
  },
  ask: {
    id: 58, kind: 'ask_user', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://sso.example.test',
    message: 'Please confirm the sign-in on your phone and choose the "Demo admins" tenant; then give control back.', conversation: 'conv-demo-0001',
  },
  // The page's file chooser (one file, several files) and a download the page started.
  file: { id: 59, kind: 'file_chooser', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://admin.example.test', multiple: false },
  files: { id: 60, kind: 'file_chooser', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://admin.example.test', multiple: true },
  // A session whose browser runs on this computer: its approved page asks for a host outside the allowed sites.
  host: {
    id: 62, kind: 'host', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://admin.example.test',
    host: 'cdn.assets-demo.example.net', port: 443,
  },
  download: {
    id: 61, kind: 'download', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://admin.example.test',
    url: 'https://admin.example.test/reports/export', suggested_name: 'users-and-roles-2026-12-13.csv',
  },
}

/** Paths of this computer the person names in the file chooser (preview `files=…`); `large` is refused as too large. */
export const chosenPaths = ['/home/demo/Documents/tenant-import-2026-12.csv', '/home/demo/Documents/certificates/admin-example-test-chain.pem', '/home/demo/Videos/screen-recording-large.mp4']

/** The display sessions of the core (preview `display=…`): the Claude Code conversation's, and the person's own. */
export const DISPLAY_AGENT = 'display-conv-demo-0001'
export const DISPLAY_PERSON = 'display-person'
export const displays: DisplayView[] = [
  { name: DISPLAY_AGENT, owner: 'conversation', conversation: 'conv-demo-0001', display: ':7', width: 1024, height: 640, state: 'active', started_ms: now - 12 * 60_000, programs: [{ terminal: 'term-display-1', program: 'gedit' }, { terminal: 'term-display-2', program: 'firefox' }] },
  { name: DISPLAY_PERSON, owner: 'person', conversation: null, display: ':5', width: 1280, height: 800, state: 'active', started_ms: now - 50 * 60_000, programs: [] },
]

/** The downloads the web session keeps on the core (preview `desktop=web-downloads`). */
export const webDownloads = [
  { id: 'dl-1', name: 'users-and-roles-2026-12-13.csv', size: 48_213 },
  { id: 'dl-2', name: 'audit-export-full-2026-q4.zip', size: 41_943_040 },
  { id: 'dl-3', name: 'invoice-2026-11.pdf', size: 312_444 },
  { id: 'dl-4', name: 'backup-config.json', size: 9_310 },
]

/** A click on a web page, held for approval: the button is named by the gate, the picture shows it. */
export const holdWeb: HoldView = {
  id: 'hold-demo-web',
  command: 'click "Remove role" [ref=e42]',
  origin: { kind: 'web', session: WEB_NAME, origin: 'https://admin.example.test' },
  forced: false,
  measuring: false,
  summary: '',
  remaining_ms: 2 * 60_000 + 40_000,
  sections: [
    {
      title: 'click "Remove role" [ref=e42]', server: 'admin.example.test', outcome: { kind: 'unmeasured', action: 'click_web_element', labels: ['Remove role'] }, summary: '', items: [], more: 0,
      notes: [
        { kind: 'gui_label', text: '', label: 'Remove role' },
        { kind: 'web_unmeasured', text: 'Not measurable on a web page: what the action does is known only to the web application. Look at the element and its page.' },
      ],
    },
  ],
}

/** `approval_picture` of the held click: the "Remove role" button on its row, drawn here as a PNG. */
export async function elementPicture(): Promise<ArrayBuffer> {
  const c = document.createElement('canvas')
  c.width = 360
  c.height = 64
  const g = c.getContext('2d')!
  g.fillStyle = '#ffffff'
  g.fillRect(0, 0, c.width, c.height)
  g.fillStyle = '#1b1d21'
  g.font = '13px sans-serif'
  g.fillText('demo-user-0007', 12, 37)
  g.fillText('Operator', 140, 37)
  g.fillStyle = '#b3261e'
  g.fillRect(236, 16, 112, 32)
  g.fillStyle = '#ffffff'
  g.fillText('Remove role', 254, 37)
  g.strokeStyle = '#e8a33d'
  g.lineWidth = 3
  g.strokeRect(232.5, 12.5, 119, 39)
  const blob = await new Promise<Blob>((r) => c.toBlob((b) => r(b!), 'image/png'))
  return blob.arrayBuffer()
}

/** Why the application's tools did not start, by code, as src-tauri/src/tools_status.rs words the detail (fake paths). */
export const toolsFailures: Record<string, { code: 'audit_locked' | 'audit_unwritable' | 'store_locked' | 'other'; detail: string }> = {
  audit_locked: {
    code: 'audit_locked',
    detail: 'the audit log /home/demo/.local/share/partnerit/audit/device-7f3a9c21-demo.jsonl could not be opened: the audit log is locked by another process',
  },
  audit_unwritable: {
    code: 'audit_unwritable',
    detail: 'the audit log /home/demo/.local/share/partnerit/audit/device-7f3a9c21-demo.jsonl could not be opened: Permission denied (os error 13)',
  },
  store_locked: {
    code: 'store_locked',
    detail: 'the registry of systems is held by another process: database /home/demo/.local/share/partnerit/registry/.beads/beads.db is locked',
  },
  other: {
    code: 'other',
    detail: 'the MCP host could not listen on its socket /run/user/1000/partnerit/mcp-demo.sock: Address already in use (os error 98)',
  },
}

// ---- the list of PartnerIT cores (cores.rs): the local core, a core on a jumphost over WSS, one over SSH. Names,
// hosts and accounts are visibly fake; nothing here is a key or a code.
/** A link that is up, as the window's state words it (fake instance, host and account). */
export const LINKED = (instance: string, host: string, account: string): NonNullable<CoreRow['link']> => ({
  state: 'linked', instance, host, account, outlives_logout: true, paired: true, key_changes: 0,
})
export const coreLocal: CoreRow = {
  id: 'local', transport: 'local', name: null, active: true, local: { installed: true, running: true }, connect_at_start: true, web_local: false,
  link: LINKED('core-demo-0001', 'workstation', 'fake-user'),
}
export const coreWss: CoreRow = {
  id: 'wss:operator@jump.example.test:7443',
  transport: 'wss',
  name: 'Jumphost of the operations team',
  active: false,
  host: 'jump.example.test',
  port: 7443,
  account: 'operator',
  core: { instance: 'core-demo-0002', host: 'jump', account: 'operator' },
  connect_at_start: true,
  web_local: false,
  link: LINKED('core-demo-0002', 'jump', 'operator'),
}
/** A Windows computer linked over WSS (its core runs in the account's console session); fake host and account. */
export const coreWssWin: CoreRow = {
  id: 'wss:User@win11.example.test:7443',
  transport: 'wss',
  name: 'Reception computer',
  active: false,
  host: 'win11.example.test',
  port: 7443,
  account: 'User',
  core: { instance: 'core-demo-0005', host: 'WIN11', account: 'User' },
  connect_at_start: true,
  web_local: false,
  link: LINKED('core-demo-0005', 'WIN11', 'User'),
}
/** The questions of the window's RDP connection that opens that computer's Windows session (windows_session.rs). */
export const windowsSessionQuestions: Record<string, RdpQuestion> = {
  unknown: {
    id: 9101, kind: 'certificate_unknown', session: coreWssWin.id, purpose: 'PartnerIT link User@win11.example.test:3389', target: 'win11.example.test:3389',
    fingerprint: 'SHA256:FAKE55wincert55FAKE55wincert55FAKE55wincert55FAKE55wincert55FAKE', known_fingerprint: null, server_name: 'WIN11', account: null, domain: null,
  },
  password: {
    id: 9102, kind: 'password', session: coreWssWin.id, purpose: 'PartnerIT link User@win11.example.test:3389', target: 'win11.example.test:3389',
    fingerprint: 'SHA256:FAKE55wincert55FAKE55wincert55FAKE55wincert55FAKE55wincert55FAKE', known_fingerprint: null, server_name: 'WIN11', account: 'User', domain: null,
  },
}
export const coreSsh: CoreRow = {
  id: 'ssh:deploy@build-01.example.test',
  transport: 'ssh',
  name: 'deploy@build-01.example.test',
  active: false,
  destination: 'deploy@build-01.example.test',
  options: ['Port=2222'],
  forward_x11: false,
  forward_agent: false,
  connect_at_start: false,
  web_local: false,
}

/** A core on a Windows computer over RDP (`rdp:{account}@{host}:{port}`), linked; fake host and account. */
export const coreRdp: CoreRow = {
  id: 'rdp:tester@win11.example.test:3389',
  transport: 'rdp',
  name: 'Windows test computer',
  active: false,
  host: 'win11.example.test',
  port: 3389,
  account: 'tester',
  core: { instance: 'core-demo-0004', host: 'WIN11', account: 'tester' },
  connect_at_start: false,
  web_local: false,
  link: LINKED('core-demo-0004', 'WIN11', 'tester'),
}

/** The questions of the window's RDP link while it links the RDP core (rdp_link.rs): its session is the core's id. */
export const rdpLinkQuestions: Record<string, RdpQuestion> = {
  unknown: {
    id: 9001, kind: 'certificate_unknown', session: coreRdp.id, purpose: 'PartnerIT link tester@win11.example.test:3389', target: 'win11.example.test:3389',
    fingerprint: 'SHA256:FAKE44linkcert44FAKE44linkcert44FAKE44linkcert44FAKE44linkcert44', known_fingerprint: null, server_name: 'WIN11', account: null, domain: null,
  },
  password: {
    id: 9002, kind: 'password', session: coreRdp.id, purpose: 'PartnerIT link tester@win11.example.test:3389', target: 'win11.example.test:3389',
    fingerprint: 'SHA256:FAKE44linkcert44FAKE44linkcert44FAKE44linkcert44FAKE44linkcert44', known_fingerprint: null, server_name: 'WIN11', account: 'tester', domain: null,
  },
}

/** The questions of ssh while the window links the SSH core (`ssh-link-prompt`); fake host, key and fingerprints. */
const LINK_PURPOSE = `ssh ${coreSsh.destination}`
export const linkQuestions: Record<string, SshLinkQuestion> = {
  hostkey: {
    id: 41,
    core: coreSsh.id,
    kind: 'host_key_unknown',
    text:
      "The authenticity of host '[build-01.example.test]:2222 ([192.0.2.41]:2222)' can't be established.\n" +
      'ED25519 key fingerprint is SHA256:FAKEjumphostFAKEjumphostFAKEjumphost00041.\n' +
      'This key is not known by any other names.\n' +
      'Are you sure you want to continue connecting (yes/no/[fingerprint])?',
    fingerprint: 'SHA256:FAKEjumphostFAKEjumphostFAKEjumphost00041',
    purpose: LINK_PURPOSE,
    yes_no: true,
  },
  password: { id: 42, core: coreSsh.id, kind: 'password', text: "deploy@build-01.example.test's password:", fingerprint: null, purpose: LINK_PURPOSE, yes_no: false },
  passphrase: { id: 43, core: coreSsh.id, kind: 'passphrase', text: "Enter passphrase for key '/home/fake-user/.ssh/id_demo_ed25519':", fingerprint: null, purpose: LINK_PURPOSE, yes_no: false },
  code: { id: 44, core: coreSsh.id, kind: 'keyboard_interactive', text: '(deploy@build-01.example.test) Verification code:', fingerprint: null, purpose: LINK_PURPOSE, yes_no: false },
  confirm: { id: 45, core: coreSsh.id, kind: 'confirm', text: 'Allow use of key /home/fake-user/.ssh/id_demo_ed25519_sk?\nKey fingerprint SHA256:FAKEkeyFAKEkeyFAKEkey00045.', fingerprint: null, purpose: LINK_PURPOSE, yes_no: true },
  other: { id: 46, core: coreSsh.id, kind: 'other', text: 'Enter PIN for ED25519-SK key /home/fake-user/.ssh/id_demo_ed25519_sk:', fingerprint: null, purpose: LINK_PURPOSE, yes_no: false },
}

/** What ssh says while a security key waits for a touch (`ssh-link-notice`). */
export const linkNotice = { kind: 'notice', text: 'Confirm user presence for key ED25519-SK SHA256:FAKEkeyFAKEkeyFAKEkey00045' }

/**
 * The agent CLIs of the core in use (`agent_clis`, crates/services/src/agents.rs). `clis=ok` (default): both logged
 * in; `mixed`: Claude Code logged in, Copilot CLI not logged in; `missing`: Claude Code found only outside the core's
 * search path, Copilot CLI not installed; `unknown`: Claude Code's state could not be read.
 */
export function agentClis(kind: string | null): AgentCliState[] {
  const claude: AgentCliState = {
    cli: 'claude', name: 'Claude Code', command: 'claude', installed: true, program: '/home/operator/.local/bin/claude', outside_path: null,
    login: 'logged_in', method: 'claude.ai', detail: null, login_command: 'claude auth login',
  }
  const copilot: AgentCliState = {
    cli: 'copilot', name: 'GitHub Copilot CLI', command: 'copilot', installed: true, program: '/usr/local/bin/copilot', outside_path: null,
    login: 'logged_in', method: 'stored_login', detail: null, login_command: 'copilot login',
  }
  if (kind === 'mixed') return [claude, { ...copilot, login: 'not_logged_in', method: null }]
  if (kind === 'missing')
    return [
      { ...claude, installed: false, program: null, outside_path: '/home/operator/.nvm/versions/node/v22.12.0/bin/claude', login: null, method: null },
      { ...copilot, installed: false, program: null, login: null, method: null },
    ]
  if (kind === 'unknown') return [{ ...claude, login: 'unknown', method: null, detail: 'the configuration could not be read' }, copilot]
  return [claude, copilot]
}

/** `cores=one` (default): the local core only; `many`: three cores, the local and the WSS core linked; `remote`: no
 *  local core, the WSS core in use; `rdp`: the local core in use, the WSS core and a linked RDP core; `none`: no core
 *  at all. */
export function coresView(kind: string | null): CoresView {
  const rows =
    kind === 'many'
      ? [coreLocal, coreWss, coreSsh]
      : kind === 'remote'
        ? [{ ...coreWss, active: true }, coreSsh]
        : kind === 'ssh'
          ? [{ ...coreLocal, active: false }, coreWss, { ...coreSsh, active: true, forward_agent: true, link: LINKED('core-demo-0003', 'build-01', 'deploy') }]
          : kind === 'rdp'
            ? [coreLocal, { ...coreWss, connect_at_start: false }, coreRdp]
          : kind === 'windows'
            ? [{ ...coreLocal, active: false }, { ...coreWssWin, active: true }]
          : kind === 'none'
            ? []
            : [coreLocal]
  const cores = rows.map((r) => ({ ...r }))
  const active = cores.find((c) => c.active)?.id ?? null
  return { cores, active, setup_needed: cores.length === 0 }
}

/** The steps the core refused while no window was attached (`core-refused-steps`), oldest first; fake hosts only. */
export function refusedSteps(): { kind: string; session: string | null; conversation: string | null; at_ms: number; summary: string }[] {
  const at = Date.now()
  return [
    { kind: 'ssh_password', session: 'ai-db01', conversation: 'conv-demo-1', at_ms: at - 52 * 60_000, summary: 'Password for operator@db01.example.test: operator@db01.example.test\'s password:' },
    { kind: 'approval', session: 'ai-web01', conversation: 'conv-demo-1', at_ms: at - 40 * 60_000, summary: 'systemctl restart nginx: restarts 1 service on web01.example.test' },
    { kind: 'rdp_certificate', session: 'ai-win-app01', conversation: null, at_ms: at - 12 * 60_000, summary: 'Connect to win-app01.example.test (certificate_unknown)' },
  ]
}

/** The steps refused in the opt-in local-browser mode (`refused=local`): a call while no window was attached, a file of
 *  the session, a connection of its browser, a host question nobody could answer; fake hosts only. */
export function refusedStepsLocal(): { kind: string; session: string | null; conversation: string | null; at_ms: number; summary: string; reason?: string }[] {
  const at = Date.now()
  return [
    { kind: 'web_window_detached', session: WEB_NAME, conversation: 'conv-demo-1', at_ms: at - 31 * 60_000, summary: 'tmux_web_click e14 on https://admin.example.test/users' },
    { kind: 'web_files_local', session: WEB_NAME, conversation: 'conv-demo-1', at_ms: at - 27 * 60_000, summary: 'files.get users-and-roles-2026-12-13.csv' },
    { kind: 'relay_refused', session: WEB_NAME, conversation: null, at_ms: at - 20 * 60_000, summary: 'Connection to intranet.example.test:443', reason: 'not_public' },
    { kind: 'web_host', session: WEB_NAME, conversation: null, at_ms: at - 18 * 60_000, summary: 'Host cdn.assets-demo.example.net:443 asked by https://admin.example.test' },
  ]
}
