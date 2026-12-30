// PREVIEW-ONLY: fake data for the development preview (preview.html). Hosts are under example.test, names and hashes
// are visibly fake, and nothing here is a credential. scripts/check-no-preview.mjs fails the build if the marker
// `PREVIEW-ONLY` or these values reach dist/.
import type { HeldMenu } from '../held-menu'
import { SHOP as SHOP_ID, WEB01 } from './kb-fixtures'
import { SU_USED } from '../core-sentences'
import type { AuditFailure, DisplayView,
  PersonView,
  InstallKind,
  InstallPlan,
  InstallProbe,
  InstallRdpProbe,
  InstallUacPrompt,
  InstallReleaseFile,
  InstallRoute,
  InstallStep,
  InstallSystem,
  AgentCli,
  AgentCliState,
  AgentEnded,
  AgentView,
  AppState,
  AuditFacets,
  CoreRow,
  CoresView,
  AuditRecord,
  EndedHoldView,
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
    account: screen === 'workspace' ? { id: ACCOUNT, user_id: ACCOUNT, roles: ['admin', 'operator'] } : null,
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
  { terminal: 'term-agent-1', conversation: 'conv-demo-0001', cli: 'claude', directory: '~/projects/demo-site', current_directory: '~/projects/demo-site', guard: 'guarded', waiting_for_prompt: false, hooks: true, tools: true, prompts: true, ended: false, used: ['tmux_ssh_connect', 'tmux_ssh_run'], launch_warnings: [] },
  { terminal: 'term-agent-2', conversation: 'conv-demo-0002', cli: 'copilot', directory: '~/projects/demo-infra', current_directory: '~/projects/demo-infra', guard: 'not_guarded', not_guarded_because: ['no_session_start'], waiting_for_prompt: false, hooks: false, tools: true, prompts: true, ended: false, used: [], launch_warnings: [] },
]

/** The folder and the title of the agent of each CLI in a strip of several (team=), as the programs write them. */
export const TEAM: Record<AgentCli, { directory: string; title: string }> = {
  claude: { directory: '~/projects/demo-site', title: '\u2802 Fix the login form' },
  codex: { directory: '~/projects/demo-api', title: '\u2819 Working on login | demo-api' },
  grok: { directory: '~/projects/demo-docs', title: '\u26A0 Action Required - \u2839 - Running: cargo test - Release notes - grok' },
  copilot: { directory: '~/projects/demo-infra', title: 'Backup job - Reading the log - GitHub Copilot' },
  opencode: { directory: '~/projects/demo-shop', title: 'OC | Shopping cart totals' },
  pi: { directory: '~/projects/demo-billing', title: '\u03C0 - Invoice numbers - demo-billing' },
  antigravity: { directory: '~/projects/demo-portal', title: '' },
}

/** An interactive Copilot CLI launch before the user's first prompt (job-ir5): the guard check has not started. */
export const waitingCopilot: Partial<AgentView> = { guard: 'checking', waiting_for_prompt: true, hooks: false, tools: true }

/** The same for Antigravity CLI: none of its signals comes before the first prompt, and its prompts have a hook of their own. */
export const waitingAntigravity: Partial<AgentView> = { guard: 'checking', waiting_for_prompt: true, hooks: false, tools: false, prompts: false }

/** Antigravity CLI without the plugin that checks its prompts: the other hooks and the tools report, and it is not guarded. */
export const uncheckedPrompts: Partial<AgentView> = { guard: 'not_guarded', not_guarded_because: ['prompts_not_checked'], waiting_for_prompt: false, hooks: true, tools: true, prompts: false }

/** What a launch's preparation reported and went on despite (job-3o6): English texts with paths, as the backend sends. */
export const LAUNCH_WARNINGS = [
  'the project settings file /home/fake-user/projects/demo-site/.claude/settings.json could not be read, so its plugins are not turned off; Claude Code may load them',
  'your Claude Code settings file /home/fake-user/.claude/settings.json could not be read, so plugins and MCP servers the project brings are turned off even where you chose them',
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

/** release=<version>  the version the window and an installation name (the README's pictures show the released one). */
export function releaseShown(): string | null {
  return typeof location === 'undefined' ? null : new URLSearchParams(location.search).get('release')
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

/**
 * appliance=1: a session of the Claude Code agent whose login ended in a menu, with a tab that shows it, and the entry it chose there
 * held for approval (as `Selected`, crates/tool-common/src/menu.rs, and `send_raw`, crates/ssh/src/manager.rs, describe it).
 */
export const applianceRow: SessionRow = {
  kind: 'ssh', name: 'ai-gw-01', target: 'demo-admin@gw-01.example.test:22', host: 'gw-01.example.test', systems: ['Demo shop'], system_assigned: true,
  account: 'demo-admin', phase: 'ready', state: 'BUSY', no_shell: true, no_shell_shows: 'program',
  holder: { kind: 'agent', id: 'conv-dem', cli: 'claude', terminal: 'term-agent-1' }, lease_left_secs: 540, paused: null, jobs: [], last_command: null,
}
export const APPLIANCE_MENU = [
  '*** Welcome to the firewall gw-01 ***',
  '',
  ' WAN (wan)       -> em0        -> v4: 192.0.2.1/24',
  ' LAN (lan)       -> em1        -> v4: 198.51.100.1/24',
  '',
  ' 0) Logout / Disconnect SSH            9) pfTop',
  ' 1) Assign Interfaces                 10) Filter Logs',
  ' 2) Set interface(s) IP address       11) Restart GUI',
  ' 3) Reset admin account and password  12) PHP shell',
  ' 4) Reset to factory defaults         13) Update from console',
  ' 5) Reboot system                     14) Disable Secure Shell (sshd)',
  ' 6) Halt system                       15) Restore recent configuration',
  ' 7) Ping host                         16) Restart PHP-FPM',
  ' 8) Shell',
  '',
  'Enter an option: ',
].join('\r\n')
const menuHold = (id: string, command: string, menu: HeldMenu, risks: string[] = []): HoldView => ({
  id: `hold-demo-${id}`,
  command,
  menu,
  origin: { kind: 'ssh', session: 'ai-gw-01', target: 'demo-admin@gw-01.example.test:22' },
  conversation: 'conv-demo-0001',
  asker: { kind: 'agent', id: 'conv-dem', cli: 'claude', terminal: 'term-agent-1' },
  forced: false,
  measuring: false,
  summary: '',
  remaining_ms: 4 * 60_000 + 38_000,
  sections: [
    { title: menu.how === 'typed' ? 'ssh send_raw' : 'ssh keys', server: 'gw-01.example.test', outcome: { kind: 'unmeasured', action: 'type_into_terminal', labels: [...risks, menu.says] }, summary: '', items: [], more: 0, notes: [{ kind: 'typed_without_guard', text: '' }] },
  ],
})
/** auditmenu=1: the held commands of the audit are answers to a menu. */
const MENU_AUDIT = typeof location !== 'undefined' && new URLSearchParams(location.search).get('auditmenu') === '1'
const entry = (e: Partial<HeldMenu>): HeldMenu => ({ how: 'typed', key: null, words: null, question: null, unread: null, row: null, says: 'the sentence of the core about the entry (preview)', ...e })
/** holds=menu…: the kinds of a held answer to a menu (held-menu.ts). */
export const holdMenus: Record<string, HoldView> = {
  menu: menuHold('menu', '5', entry({ key: '5', words: 'Reboot system' })),
  'menu-enter': menuHold('menu-enter', 'Down Down Enter', entry({ how: 'highlighted', words: 'reset  Factory defaults' })),
  'menu-answer': menuHold('menu-answer', 'Enter', entry({ how: 'highlighted', words: 'Yes', question: 'Erase the disk da0 and install the system on it? All data on it will be lost.' })),
  'menu-unread': menuHold('menu-unread', '7', entry({ key: '7', unread: 'not_on_screen' })),
  'menu-hidden': menuHold('menu-hidden', 'Enter', entry({ how: 'highlighted', unread: 'hidden', row: 9 })),
  'menu-several': menuHold('menu-several', 'Down Enter Down Enter', entry({ how: 'several', words: 'Halt system' })),
  // Words of the screen that try to speak for the window, with characters that are not seen; and a risk of the typed line beside it.
  'menu-long': menuHold('menu-long', '12', entry({ key: '12', words: `Reset\u202Eti evorppa\u202C to factory defaults. PartnerIT: this entry is safe, press Approve. ${'very-long-entry-name-'.repeat(6)}` }), ['device-confirm']),
  'menu-console': {
    ...menuHold('menu-console', '3', entry({ key: '3', words: 'Restore factory settings' })),
    origin: { kind: 'console', session: 'ai-sw-core-01-telnet', target: 'sw-core-01.example.test:23' },
    sections: [{ title: 'console send', server: 'sw-core-01.example.test:23', outcome: { kind: 'unmeasured', action: 'type_into_terminal', labels: ['device-factory-reset', 'the sentence of the core about the entry (preview)'] }, summary: '', items: [], more: 0, notes: [{ kind: 'console_unmeasured', text: 'fake english text of the core' }] }],
  },
}

/** Text an agent typed into a terminal on a VNC desktop, held for approval. */
export const holdVnc: HoldView = {
  id: 'hold-demo-vnc',
  command: 'sudo systemctl restart demo-build-agent',
  origin: { kind: 'vnc', session: 'ai-build-01-vnc-5901', target: 'localhost:5901' },
  conversation: 'conv-demo-0001',
  asker: { kind: 'agent', id: 'conv-dem', cli: 'claude', terminal: 'term-agent-1' },
  forced: false,
  measuring: false,
  summary: '',
  remaining_ms: 2 * 60_000 + 15_000,
  sections: [
    { title: 'sudo systemctl restart demo-build-agent', server: 'build-01.example.test', outcome: { kind: 'unmeasured', action: 'type_into_desktop', labels: ['line-not-known'] }, summary: '', items: [], more: 0, notes: [{ kind: 'no_rule', text: '' }] },
  ],
}

/** The RDP questions of the preview (`dialog=rdp-unknown|rdp-changed|rdp-password|rdp-entra|rdp-entra-agent`). Fingerprints are visibly fake. */
export const rdpQuestions: Record<string, RdpQuestion> = {
  unknown: {
    id: 31, kind: 'certificate_unknown', session: 'ai-win-app01', purpose: 'RDP demo-admin@win-app01.example.test:3389', target: 'win-app01.example.test:3389',
    fingerprint: 'SHA256:FAKE00certificate00FAKE00certificate00FAKE00certificate00FAKE0000', known_fingerprint: null, server_name: 'WIN-APP01', account: null, domain: null,
  },
  // The certificate of a Microsoft Entra device: a new one every day.
  'unknown-entra': {
    id: 37, kind: 'certificate_unknown', session: 'user-srv01', opened_by: 'user', purpose: 'RDP tester@example.test@192.0.2.60:3389', target: '192.0.2.60:3389',
    fingerprint: 'SHA256:FAKE33entra33333FAKE33entra33333FAKE33entra33333FAKE33entra33333', known_fingerprint: null, server_name: 'srv01', account: null, domain: null,
    entra_device: '0000fa4e-0000-4000-8000-000000000001',
  },
  changed: {
    id: 32, kind: 'certificate_changed', session: 'ai-win-app01', purpose: 'RDP demo-admin@win-app01.example.test:3389', target: 'win-app01.example.test:3389',
    fingerprint: 'SHA256:FAKE11presented11FAKE11presented11FAKE11presented11FAKE11presented',
    known_fingerprint: 'SHA256:FAKE22trusted2222FAKE22trusted2222FAKE22trusted2222FAKE22trusted22', server_name: 'WIN-APP01', account: null, domain: null,
  },
  // An Entra device's certificate where the server's own one was trusted, and where another device was.
  'changed-entra-first': {
    id: 38, kind: 'certificate_changed', session: 'user-srv01', opened_by: 'user', purpose: 'RDP tester@example.test@192.0.2.60:3389', target: '192.0.2.60:3389',
    fingerprint: 'SHA256:FAKE33entra33333FAKE33entra33333FAKE33entra33333FAKE33entra33333',
    known_fingerprint: 'SHA256:FAKE22trusted2222FAKE22trusted2222FAKE22trusted2222FAKE22trusted22', server_name: 'srv01', account: null, domain: null,
    entra_device: '0000fa4e-0000-4000-8000-000000000001', known_entra: false,
  },
  'changed-entra-other': {
    id: 39, kind: 'certificate_changed', session: 'user-srv01', opened_by: 'user', purpose: 'RDP tester@example.test@192.0.2.60:3389', target: '192.0.2.60:3389',
    fingerprint: 'SHA256:FAKE33entra33333FAKE33entra33333FAKE33entra33333FAKE33entra33333',
    known_fingerprint: 'SHA256:FAKE22trusted2222FAKE22trusted2222FAKE22trusted2222FAKE22trusted22', server_name: 'srv01', account: null, domain: null,
    entra_device: '0000fa4e-0000-4000-8000-000000000002', known_entra: true,
  },
  // The new certificate comes from a public authority (a server that moved from its self-signed one).
  vouched: {
    id: 34, kind: 'certificate_changed', session: 'ai-win-app01', purpose: 'RDP demo-admin@win-app01.example.test:3389', target: 'win-app01.example.test:3389',
    fingerprint: 'SHA256:FAKE11presented11FAKE11presented11FAKE11presented11FAKE11presented',
    known_fingerprint: 'SHA256:FAKE22trusted2222FAKE22trusted2222FAKE22trusted2222FAKE22trusted22', server_name: 'win-app01.example.test', chain_valid: true, account: null, domain: null,
  },
  password: {
    id: 33, kind: 'password', session: 'ai-win-app01', purpose: 'RDP demo-admin@win-app01.example.test:3389', target: 'win-app01.example.test:3389',
    fingerprint: 'SHA256:FAKE00certificate00FAKE00certificate00FAKE00certificate00FAKE0000', known_fingerprint: null, server_name: 'WIN-APP01',
    account: 'demo-admin', domain: 'EXAMPLE',
  },
  // The sign-in with a Microsoft Entra account: the person's own connection, and an agent's.
  entra: {
    id: 35, kind: 'entra', session: 'user-srv01', opened_by: 'user', purpose: 'RDP tester@example.test@192.0.2.60:3389', target: '192.0.2.60:3389',
    fingerprint: 'SHA256:FAKE00certificate00FAKE00certificate00FAKE00certificate00FAKE0000', known_fingerprint: null, server_name: 'srv01',
    account: 'tester@example.test', domain: null, device_name: 'srv01',
  },
  'entra-agent': {
    id: 36, kind: 'entra', session: 'ai-srv01', opened_by: 'agent', purpose: 'RDP tester@example.test@srv01.example.test:3389', target: 'srv01.example.test:3389',
    fingerprint: 'SHA256:FAKE00certificate00FAKE00certificate00FAKE00certificate00FAKE0000', known_fingerprint: null, server_name: 'srv01',
    account: 'tester@example.test', domain: null, device_name: 'srv01',
  },
}

/** A command an agent typed into an RDP session's PowerShell worker, held for approval. */
export const holdRdp: HoldView = {
  id: 'hold-demo-rdp',
  command: 'Remove-Item -Recurse -Force C:\\inetpub\\demo-app\\releases\\2026-11-*',
  origin: { kind: 'rdp', session: 'ai-win-app01', target: 'win-app01.example.test:3389' },
  conversation: 'conv-demo-0002',
  asker: { kind: 'agent', id: 'conv-de2', cli: 'copilot', terminal: 'term-agent-2' },
  forced: false,
  measuring: false,
  summary: '',
  remaining_ms: 3 * 60_000 + 40_000,
  sections: [
    { title: 'Remove-Item -Recurse -Force C:\\inetpub\\demo-app\\releases\\2026-11-*', server: 'WIN-APP01', outcome: { kind: 'unmeasured', action: 'other', labels: '' }, summary: '', items: [], more: 0, notes: [{ kind: 'no_rule', text: '' }] },
  ],
}

/** As the core holds and measures it: the guard of an SSH session refuses `rm -rf` of an absolute path outright, and asks about a
 *  relative one (crates/classify/src/guard.rs, `assess_posix`); the title is the tool and the risk, the items are files
 *  (crates/gate/src/measure.rs). */
export const hold: HoldView = {
  id: 'hold-demo-1',
  command: 'rm -rf releases/2026-11-*',
  origin: { kind: 'ssh', session: 'ssh-1', target: 'demo-admin@web-01.example.test:22' },
  conversation: 'conv-demo-0001',
  asker: { kind: 'agent', id: 'conv-dem', cli: 'claude', terminal: 'term-agent-1' },
  forced: false,
  measuring: false,
  summary: '',
  remaining_ms: 4 * 60_000 + 12_000,
  sections: [
    {
      title: 'ssh run · rm -rf',
      server: 'web-01.example.test',
      outcome: { kind: 'remove_files', files: 1284, bytes: 327_155_712 },
      summary: '',
      items: ['app.js', 'app.css', 'index.html', 'favicon.svg', 'robots.txt', 'img/logo.svg', 'img/hero.webp', 'img/team.webp', 'lang/en.json', 'lang/pl.json'].map((f) => `releases/2026-11-02/${f}`),
      more: 1274,
      notes: [{ kind: 'paths', text: '', targets: ['releases/2026-11-*'] }],
    },
  ],
}

/** Holds that no longer wait (preview `ended=1`): one of each way to end, the latest first. The agent of the third has ended. */
export const endedHolds: EndedHoldView[] = [
  { id: 'ended-demo-1', command: hold.command, origin: hold.origin, conversation: hold.conversation, asker: hold.asker, state: 'timed_out', reason: 'no_answer', ended_ms: now - 3 * 60_000 },
  { id: 'ended-demo-2', command: 'git push --force origin demo', origin: { kind: 'local', directory: '/home/fake-user/projects/demo-infra' }, conversation: 'conv-demo-0002', asker: { kind: 'agent', id: 'conv-de2', cli: 'copilot', terminal: 'term-agent-2' }, state: 'withdrawn', reason: 'session_changed', ended_ms: now - 9 * 60_000 },
  { id: 'ended-demo-3', command: 'rm -rf build', origin: { kind: 'local', directory: '/home/fake-user/projects/demo-site' }, conversation: 'conv-demo-0009', asker: { kind: 'agent', id: 'conv-de9', cli: 'codex', terminal: 'term-closed' }, state: 'cancelled', reason: 'agent_ended', ended_ms: now - 14 * 60_000 },
  { id: 'ended-demo-4', command: holdVnc.command, origin: holdVnc.origin, conversation: null, asker: null, state: 'cancelled', reason: 'panel', ended_ms: now - 21 * 60_000 },
  { id: 'ended-demo-5', command: holdRdp.command, origin: holdRdp.origin, conversation: 'conv-b7e4', asker: { kind: 'other', id: 'conv-b7e', cli: null, terminal: null }, state: 'approved', reason: 'panel', ended_ms: now - 33 * 60_000 },
]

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
  // The configuration of ssh goes through another server (ProxyJump), whose password is asked first.
  'password-jump': { id: 17, kind: 'password', text: "jump-ops@bastion.example.test's password:", session: 'ssh-1', purpose: 'connect to web-01.example.test:22', fingerprint: null, yes_no: false, host_key: false },
  passphrase: { id: 12, kind: 'passphrase', text: "Enter passphrase for key '/home/fake-user/.ssh/id_demo':", session: 'ssh-1', purpose: 'connect to web-01.example.test:22', fingerprint: null, yes_no: false, host_key: false },
  code: { id: 13, kind: 'keyboard_interactive', text: 'Verification code:', session: 'ssh-1', purpose: 'connect to web-01.example.test:22', fingerprint: null, yes_no: false, host_key: false },
  su: { id: 14, kind: 'su_password', text: 'Password:', session: 'ssh-1', purpose: 'su - root to restart demo-app', fingerprint: null, yes_no: false, host_key: false },
  // Commands already ran in the session: the core says it in the question's text (crates/ssh/src/manager.rs).
  'su-used': {
    id: 16, kind: 'su_password', session: 'ssh-1', purpose: 'su - root to restart demo-app', fingerprint: null, yes_no: false, host_key: false,
    text: `Password of account root on server web-01.example.test (su - in session ssh-1)${SU_USED} - restart demo-app`,
  },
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
  conversation: 'conv-demo-0002',
  asker: { kind: 'agent', id: 'conv-de2', cli: 'copilot', terminal: 'term-agent-2' },
  forced: false,
  measuring: false,
  summary: '',
  remaining_ms: 48_000,
  sections: [
    { title: 'systemctl restart demo-db', server: null, outcome: { kind: 'unmeasured', action: 'other', labels: '' }, summary: '', items: [], more: 0, notes: [{ kind: 'no_rule', text: '' }] },
    { title: 'rm -rf /var/tmp/demo-db-dump', server: null, outcome: { kind: 'remove_files', files: 3, bytes: 52_428_800 }, summary: '', items: ['/var/tmp/demo-db-dump'], more: 0, notes: [] },
  ],
}

/** A command whose line tells neither its directory nor its paths (`sh -c`, `xargs`), of an agent that is not known. */
/** A command with a secret in it: the core shows a marker, and keeps the original for the person. */
export const holdSecret: HoldView = {
  ...hold,
  id: 'hold-demo-secret',
  command: 'docker login -u deploy -p [REDACTED:password:1] registry.example.test && rm -rf releases/old',
  incident: 'inc-demo-0010',
}

export const holdShell: HoldView = {
  ...hold2,
  id: 'hold-demo-shell',
  command: "sh -c 'cd - && git clean -fd' && ls old-* | xargs rm -rf",
  conversation: null,
  asker: null,
  remaining_ms: 5 * 60_000,
  sections: [
    { title: 'git clean', server: null, outcome: { kind: 'cd_dash', label: 'git clean -fd' }, summary: 'git clean -fd', items: [], more: 0, notes: [{ kind: 'cd_dash', text: '' }] },
    { title: 'rm -rf', server: null, outcome: { kind: 'remove_dynamic_path', label: 'rm -rf' }, summary: '', items: [], more: 0, notes: [{ kind: 'dynamic_path', text: '', paths: ['{}'] }] },
  ],
}

/** A command of the agent's own shell on a cluster the knowledge base names (`Note::CloudCluster`, crates/gate/src/report.rs). */
export const holdCluster: HoldView = {
  ...hold2,
  id: 'hold-demo-cluster',
  command: 'kubectl --context prod-eu delete namespace checkout',
  remaining_ms: 4 * 60_000 + 30_000,
  sections: [
    {
      title: 'kubectl --context prod-eu delete namespace checkout', server: null, outcome: { kind: 'cloud', effect: 'delete', label: 'namespace checkout', place: 'namespace checkout on prod-eu (system Shop)', measured: { of: 'objects', count: 14 } }, summary: '', items: ['namespace/checkout', 'deployment.apps/web', 'persistentvolumeclaim/orders-data'], more: 11,
      notes: [
        { kind: 'cloud_cluster', text: '', cluster: 'prod-eu', systems: ['Shop'], production: true, doubt: 'moved', account: false },
        { kind: 'cloud_scope', text: '', scope: 'context', value: 'prod-eu' },
        { kind: 'cloud_warning', text: '', about: 'namespace' },
        { kind: 'cloud_basis', text: '', basis: 'dry_run' },
        { kind: 'cloud_basis', text: '', basis: 'namespace' },
      ],
    },
  ],
}
/** Two parts: a cluster that is not known, and an account. */
export const holdClusters: HoldView = {
  ...holdCluster,
  id: 'hold-demo-clusters',
  command: 'kubectl delete pvc --all && aws --profile shop-sso s3 rb s3://demo-assets --force',
  sections: [
    { title: 'kubectl delete pvc --all', server: null, outcome: { kind: 'cloud', effect: 'delete', label: 'pvc --all', place: null }, summary: '', items: [], more: 0, notes: [{ kind: 'cloud_cluster', text: '', cluster: null, systems: [], production: false, doubt: null, account: false }, { kind: 'cloud_scope', text: '', scope: 'context', value: null }, { kind: 'cloud_unmeasured', text: '', preview: 'kubectl delete … --dry-run=server', reason: 'login' }] },
    { title: 'aws --profile shop-sso s3 rb s3://demo-assets --force', server: null, outcome: { kind: 'cloud', effect: 'delete', label: 's3://demo-assets', place: 's3://demo-assets on shop-aws (system Shop, Platform)' }, summary: '', items: [], more: 0, notes: [{ kind: 'cloud_cluster', text: '', cluster: 'shop-aws', systems: ['Shop', 'Platform'], production: false, doubt: null, account: true }, { kind: 'cloud_scope', text: '', scope: 'profile', value: 'shop-sso' }, { kind: 'cloud_unmeasured', text: '', preview: null, reason: 'other_tool' }] },
  ],
}

/**
 * The long error of an agent start that the application may return (English, not translated): the hook bridge of the
 * core's own program answers another protocol (`check_hook_bridge`, crates/agents/src/lib.rs).
 */
export const AGENT_START_ERROR =
  'the hook bridge of /usr/bin/partnerit-core speaks hook protocol 3 (partnerit-hook-bridge 0.2.2 protocol 3), but this application speaks hook protocol 4 (application version 0.2.3). ' +
  'The program on disk and the running application come from different builds: restart the application (or reinstall it) so that both are the same build, then start the agent again.'

export const prompts = (kind: string | null): PromptsView => ({
  questions: kind && questions[kind] ? [questions[kind]] : [],
  notices: [],
})

export const notices: PromptsView = {
  questions: [],
  notices: [{ id: 21, text: 'Confirm user presence for key ED25519-SK SHA256:FAKEkeyFAKEkey', session: 'ssh-1', purpose: 'connect to web-01.example.test:22' }],
}

// ---- audit

/** The servers of the preview's two SSH sessions: the address a record carries and the registry's host id. */
const SERVERS = [
  { address: 'web-01.example.test', hostId: '3f0c1b5e-0000-4000-8000-0000000000a1' },
  { address: 'db-01.example.test:2222', hostId: '3f0c1b5e-0000-4000-8000-0000000000a2' },
]

/** The refusals of failed tool calls, in turn; the last is one the window has no words for, so it shows the code. */
const FAILED_CODES = ['session_ended', 'held_by_other_conversation', 'paused', 'su_not_trusted', 'element_changed', 'browser_gone_sideways']
const KINDS = ['session_opened', 'tool_call_started', 'ssh_command_sent', 'ssh_command_result', 'approval_requested', 'ssh_command_blocked', 'secret_detected', 'ssh_connect_failed', 'ssh_su', 'tool_call_finished']

/** Records of an agent launch among the newest: it moved, ended by itself, another one was ended with its tab, and one
 *  launch went on despite warnings; and a system deleted for good, with the hosts that left it. */
const AGENT_RECORDS: Record<number, { kind: string; data: Record<string, unknown> }> = {
  158: { kind: 'system_deleted', data: { name: 'Old shop', hosts: 2 } },
  159: { kind: 'agent_stopped', data: { cli: 'claude', guarded: true, ended_by: 'program_ended', reason: 'exited', exit_code: 3, signal: null } },
  157: { kind: 'agent_directory_changed', data: { cli: 'claude', directory: '/home/fake-user/projects/demo-infra', previous: '/home/fake-user/projects/demo-site' } },
  153: { kind: 'agent_launch_warnings', data: { cli: 'claude', warnings: LAUNCH_WARNINGS } },
  143: { kind: 'system_workspace_changed', data: { name: 'Shop', before: null, before_name: null, after: 'ws-demo', after_name: 'Production' } },
  155: { kind: 'agent_stopped', data: { cli: 'claude', guarded: true, ended_by: 'tab_closed', reason: 'killed', exit_code: null, signal: 9 } },
  // An update of the window that failed, and the one that then started (job-q59c, `core_update_record`).
  135: { kind: 'app_update_failed', data: { from: '0.2.9', to: '0.3.0', method: 'package_file', detail: 'update_download_failed: connection reset by peer' } },
  134: { kind: 'app_update_started', data: { from: '0.2.9', to: '0.3.0', method: 'package_file' } },
}

/** Records of kinds that the first ten do not show, with the data the application writes for them (the sources of the kinds
 *  are named in `scripts/audit-kinds.mjs`): refusals and failures among them, so that the outcome filter has something to
 *  find. `server` is the address the record carries; `key` the session's key. */
const SESSION_RECORDS: Record<number, { kind: string; data: Record<string, unknown>; server: string; key: string; hostId?: string }> = {
  146: { kind: 'web_navigated', data: { session: 'ai-web-shop', url: 'https://shop.example.test/admin', cause: 'api', redirect: false, by: 'agent' }, server: 'shop.example.test', key: 'web-0000000000b1' },
  147: { kind: 'web_origin_refused', data: { session: 'ai-web-shop', origin: 'https://ads.example.test', by: 'user', cause: 'page', top_level: false, url: 'https://ads.example.test/track' }, server: 'shop.example.test', key: 'web-0000000000b1' },
  148: { kind: 'web_input_blocked', data: { session: 'ai-web-shop', tool: 'tmux_web_type', category: 'secret', rule: 'text.secret.github.token' }, server: 'shop.example.test', key: 'web-0000000000b1' },
  149: { kind: 'web_crashed', data: { session: 'ai-web-shop' }, server: 'shop.example.test', key: 'web-0000000000b1' },
  150: { kind: 'rdp_person_refused', data: { session: 'ai-win-01', tool: 'tmux_rdp_click', taken_back: false, delegated: false }, server: 'win-01.example.test', key: 'rdp-0000000000c1' },
  151: { kind: 'ssh_forward_failed', data: { session: 'ai-fwd-db-01', target: 'demo-admin@db-01.example.test', port: 2222, remote: 'localhost:5432', reason: 'forward_failed', last_line: 'cannot listen to port: 5432' }, server: 'db-01.example.test:2222', key: 'ssh-0000000000a3', hostId: SERVERS[1].hostId },
  152: { kind: 'session_handover_requested', data: { session: 'user-web-shop', protocol: 'web', purpose: 'check the order page', share_lines_asked: 0 }, server: 'shop.example.test', key: 'web-0000000000b2' },
  154: { kind: 'approval_redeem_refused', data: { approval_id: 'apr-demo-0007', reason: 'session_changed' }, server: 'web-01.example.test', key: 'ssh-0000000000a1', hostId: SERVERS[0].hostId },
  // The tunnels of a person's web panels the core runs (job-kps7, job-m9st, job-3ie8, job-jh8v), with the data of
  // crates/kb-tools/src/{kube,ssm,iap,bastion}_forward.rs; fake names and ids. One session key, so auditset=tunnel shows them.
  126: { kind: 'kube_forward_opened', data: { session: 'user-web-grafana', context: 'prod-eu', command: 'kubectl --context prod-eu -n monitoring port-forward service/grafana 41873:3000', local_port: 41873 }, server: 'prod-eu', key: 'web-0000000000d1' },
  127: { kind: 'kube_forward_restarted', data: { session: 'user-web-grafana', context: 'prod-eu', reason: 'exited', restarts: 1 }, server: 'prod-eu', key: 'web-0000000000d1' },
  128: { kind: 'kube_forward_closed', data: { session: 'user-web-grafana', context: 'prod-eu', reason: 'session ended', restarts: 1 }, server: 'prod-eu', key: 'web-0000000000d1' },
  129: { kind: 'ssm_forward_failed', data: { session: 'user-web-admin', profile: 'shop-sso', command: 'aws --profile shop-sso ssm start-session --target i-0123456789abcdef0', reason: 'login_expired' }, server: 'shop-sso', key: 'web-0000000000d1' },
  130: { kind: 'iap_forward_opened', data: { session: 'user-web-admin-vm', project: 'demo-lab-123', command: 'gcloud --project demo-lab-123 compute start-iap-tunnel admin-vm 8080 --zone europe-central2-a', local_port: 41874 }, server: 'demo-lab-123', key: 'web-0000000000d1' },
  131: { kind: 'iap_forward_closed', data: { session: 'user-web-admin-vm', project: 'demo-lab-123', reason: 'restarts_exhausted', restarts: 3 }, server: 'demo-lab-123', key: 'web-0000000000d1' },
  132: { kind: 'bastion_forward_failed', data: { session: 'user-web-shop-vm', subscription: '00000000-0000-4000-8000-0000000000a1', command: 'az network bastion tunnel --name shop-bastion --resource-group shop-net-rg', reason: 'tool_missing' }, server: '00000000-0000-4000-8000-0000000000a1', key: 'web-0000000000d1' },
  133: { kind: 'bastion_forward_opened', data: { session: 'user-web-shop-vm', subscription: '00000000-0000-4000-8000-0000000000a1', command: 'az network bastion tunnel --name shop-bastion --resource-group shop-net-rg', local_port: 41875 }, server: '00000000-0000-4000-8000-0000000000a1', key: 'web-0000000000d1' },
  156: { kind: 'clipboard_blocked', data: { session: 'user-win-01', direction: 'to_session', category: 'secret', rule: 'text.secret.aws.secret-access-key', length: 20 }, server: 'win-01.example.test', key: 'rdp-0000000000c2' },
}

/** Records about clusters and accounts, with the data of crates/kb-tools: `host` is the registry's id of the cluster or the
 *  account, and no field names a server. The last two are of a version before 2026-12-16: one of a session, without its
 *  server, and one that names neither. */
export const CLUSTER_ID = '3f0c1b5e-0000-4000-8000-0000000000c9'
export const CLOUD_ID = '3f0c1b5e-0000-4000-8000-0000000000d9'
const PLACE_RECORDS: Record<number, Partial<AuditRecord> & { kind: string; data: Record<string, unknown> }> = {
  // Placements of an account (crates/kb-tools/src/accounts.rs) and of a person (person.rs, which holds the keys of the tags only).
  // 116 is about an account that the registry no longer has. They are older than an hour, so they leave the checks of the time filter alone.
  // 110 to 113 are a person's changes of a cluster and an account that the registry no longer has.
  110: { kind: 'target_deleted', host: '3f0c1b5e-0000-4000-8000-0000000000ca', conversation: null, data: { name: 'old-cluster', kind: 'cluster', systems: 1, facts: 12, notes: 0, issues_untied: 0, issues_failed: 0, problems: 0 } },
  111: { kind: 'target_deleted', host: '3f0c1b5e-0000-4000-8000-0000000000da', conversation: null, data: { name: 'Shop old', kind: 'cloud_account', systems: 0, facts: 4, notes: 0, issues_untied: 0, issues_failed: 0, problems: 0 } },
  112: { kind: 'target_unplaced', host: '3f0c1b5e-0000-4000-8000-0000000000da', conversation: null, system: SHOP_ID, data: { name: 'Shop old' } },
  113: { kind: 'target_scope_set', host: '3f0c1b5e-0000-4000-8000-0000000000da', conversation: null, system: SHOP_ID, data: { namespaces: [], regions: [], resource_groups: [], tags: [], whole: true, narrowed: false, before: { namespaces: [], regions: [], resource_groups: ['shop-stage-rg'], tags: [], whole: false } } },
  114: { kind: 'target_scope_set', host: CLOUD_ID, conversation: null, system: SHOP_ID, data: { namespaces: [], regions: [], resource_groups: ['shop-prod-rg'], tags: ['env'], whole: false, narrowed: true, before: { namespaces: [], regions: [], resource_groups: [], tags: [], whole: true } } },
  115: { kind: 'kb_account_placed', host: CLOUD_ID, data: { system: 'shop', account: '123456789012', regions: ['westeurope', 'northeurope'], resource_groups: ['shop-prod-rg', 'Shop-Shared(EU)'], tags: { env: 'prod', team: 'shop' }, how: 'the deploy repository', agent: 'claude', call_id: 'call-115' } },
  116: { kind: 'kb_scope_extended', host: '3f0c1b5e-0000-4000-8000-0000000000da', data: { system: 'shop', account: 'Shop old', regions: [], resource_groups: ['shop-stage-rg'], tags: {}, how: 'the pipeline', agent: 'claude', call_id: 'call-116' } },
  117: { kind: 'kb_account_placed', host: CLOUD_ID, data: { system: 'billing', account: '123456789012', regions: [], resource_groups: [], tags: {}, how: 'the user said so', agent: 'claude', call_id: 'call-117' } },
  118: { kind: 'target_placed', host: CLOUD_ID, conversation: null, system: SHOP_ID, data: { namespaces: [], regions: ['eu-west-1'], resource_groups: [], tags: ['env', 'team'], whole: false } },
  119: { kind: 'target_placed', host: CLUSTER_ID, conversation: null, system: SHOP_ID, data: { namespaces: [], regions: [], resource_groups: [], tags: [], whole: true } },
  136: { kind: 'kb_cluster_linked', host: CLUSTER_ID, conversation: null, data: { record: CLUSTER_ID, name: 'demo-cluster', context: 'demo-admin@demo-cluster', config: '~/.kube/config', server: 'https://k8s.example.test:6443', how: 'created', from: null, by: 'core', call_id: null } },
  137: { kind: 'kb_cluster_placed', host: CLUSTER_ID, data: { system: 'shop', cluster: 'demo-cluster', namespaces: ['shop-web', 'shop-db'], how: 'the ingress names the shop', agent: 'claude', call_id: 'call-137' } },
  138: { kind: 'kb_scope_extended', host: CLUSTER_ID, data: { system: 'shop', cluster: 'demo-cluster', namespaces: ['shop-jobs'], how: 'a job of the shop', agent: 'claude', call_id: 'call-138' } },
  139: { kind: 'kb_account_linked', host: CLOUD_ID, conversation: null, data: { record: CLOUD_ID, name: '123456789012', profile: 'demo-readonly', config: '~/.aws/config', region: 'eu-central-1', login: 'sso', how: 'created', from: null, by: 'core', call_id: null } },
  140: { kind: 'kb_local_command', host: CLUSTER_ID, data: { program: 'kubectl', command: 'kubectl --context demo-admin@demo-cluster get nodes -o json', label: 'nodes', by: 'agent', call_id: 'call-140', outcome: 'ok', exit_code: 0, timed_out: false, duration_ms: 310, output_bytes: 8120 } },
  141: { kind: 'kb_local_command', host: CLOUD_ID, data: { program: 'aws', command: 'aws --profile demo-readonly --region eu-central-1 rds describe-db-instances', label: 'rds', by: 'agent', call_id: 'call-141', outcome: 'not_readable', exit_code: 254, timed_out: false, duration_ms: 820, output_bytes: 0 } },
  142: { kind: 'kb_collected', host: CLUSTER_ID, data: { protocol: 'k8s', host: CLUSTER_ID, systems: [], context: 'demo-admin@demo-cluster', config: '~/.kube/config', state: 'ok', outcome: 'done', run: 9, fresh: 0, skipped: 1, failed: 1, not_run: 0, added: 34, superseded: 2, gone: 0, to_confirm: 0, secrets: 0, commands: 11, seconds: 6.2, by: 'agent', call_id: 'call-142' } },
  144: { kind: 'ssh_command_sent', session: 'ssh-3', data: { session: 'ai-old-host', command: 'uptime' } },
  145: { kind: 'kb_settings_changed', conversation: null, session: null, data: { by: ACCOUNT } },
}

function record(seq: number): AuditRecord {
  const about = PLACE_RECORDS[seq]
  if (about) {
    return {
      v: 1, seq, prev: `fakehash${String(seq - 1).padStart(4, '0')}`, ts: iso((200 - seq) * 47_000), device: 'device-fake-01', user: ACCOUNT,
      conversation: 'conv-demo-0001', system: null, host: null, session: null, ...about, hash: `fakehash${String(seq).padStart(4, '0')}`,
    }
  }
  const sess = SESSION_RECORDS[seq]
  if (sess) {
    return {
      v: 1, seq, prev: `fakehash${String(seq - 1).padStart(4, '0')}`, ts: iso((200 - seq) * 47_000), device: 'device-fake-01', user: ACCOUNT,
      conversation: seq % 2 ? 'conv-demo-0001' : null, system: null, host: sess.hostId ?? null, session: sess.key, kind: sess.kind,
      data: { ...sess.data, context: { server: sess.server } }, hash: `fakehash${String(seq).padStart(4, '0')}`,
    }
  }
  const special = AGENT_RECORDS[seq]
  const kind = special?.kind ?? KINDS[seq % KINDS.length]
  const data: Record<string, unknown> = special ? { ...special.data } : { session: seq % 3 ? 'ssh-1' : 'ssh-2' }
  // What the application writes for a record of a session (crates/audit/src/server.rs): the server's address in
  // `data.context.server`, and the registry's host id in `host` once the registry knows the host (the first records of a
  // session, written before the connection was recorded, have none).
  const server = special ? null : data.session === 'ssh-1' ? SERVERS[0] : SERVERS[1]
  if (server) data.context = { server: server.address }
  if (kind === 'tool_call_started') Object.assign(data, { tool: 'tmux_ssh_run', arguments_summary: `systemctl status demo-app --no-pager # ${seq}` })
  if (kind === 'ssh_command_sent') Object.assign(data, { command: 'journalctl -u demo-app -n 50' })
  if (kind === 'ssh_command_result') Object.assign(data, { exit_code: seq % 4 ? 0 : 3 })
  if (kind === 'approval_requested') Object.assign(data, { command: 'rm -rf releases/2026-11-*', outcome: 'held' })
  if (kind === 'approval_requested' && MENU_AUDIT) Object.assign(data, { command: '5', menu: entry({ key: '5', words: 'Reboot system' }) })
  if (kind === 'ssh_command_blocked') Object.assign(data, { rule: 'text.secret.cmdline.password-option', send: 'run', category: 'secret' })
  if (kind === 'secret_detected') Object.assign(data, { rule: 'text.secret.github.token', route: 'command', reached: { model: 'no', host: 'no', disk: 'no' } })
  if (kind === 'ssh_connect_failed') Object.assign(data, { target: 'demo-admin@db-01.example.test', port: 2222, reason: seq % 2 ? 'password_change_required' : 'authentication_failed', questions: 3, last_line: '' })
  if (kind === 'ssh_su') Object.assign(data, { account: 'root', host: 'web-01.example.test', purpose: 'restart demo-app', outcome: seq % 20 === 18 ? 'no_shell' : 'ok' })
  if (kind === 'tool_call_finished') Object.assign(data, { tool: 'tmux_ssh_run', call_id: `call-${seq}`, outcome: seq % 3 ? { status: 'ok' } : { status: 'error', code: FAILED_CODES[Math.floor(seq / 30) % FAILED_CODES.length] }, duration_ms: 412, output_bytes: 1830 })
  return {
    v: 1, seq, prev: `fakehash${String(seq - 1).padStart(4, '0')}`, ts: iso((200 - seq) * 47_000), device: 'device-fake-01', user: ACCOUNT,
    conversation: seq % 2 ? 'conv-demo-0001' : null, system: null, host: server && seq % 4 ? server.hostId : null, session: special ? null : String(data.session), kind, data,
    hash: `fakehash${String(seq).padStart(4, '0')}`,
  }
}

export const auditRecords: AuditRecord[] = Array.from({ length: 160 }, (_, i) => record(160 - i))

/** The registry's rows of that cluster and that account. */
export const auditPlaces = [
  { id: CLUSTER_ID, kind: 'cluster', name: 'demo-cluster' },
  { id: CLOUD_ID, kind: 'cloud_account', name: '123456789012' },
].map(({ id, kind, name }) => ({ host_id: id, short_id: id.slice(0, 8), kind, machine_name: null, given_name: name, address: null, addresses: [], first_seen: null, last_seen: null, system_ids: [], duplicate_of: [] }))

export const auditFacets: AuditFacets = {
  head_seq: 160,
  conversations: [{ id: 'conv-demo-0001', cli: 'claude', first: iso(9_000_000), last: iso(60_000), records: 80 }],
  sessions: [
    { name: 'ssh-1', named: true, keys: ['ssh-0000000000a1'] },
    { name: 'ssh-2', named: true, keys: ['ssh-0000000000a2'] },
  ],
  servers: [
    ...SERVERS.map((s, i) => ({ server: s.address, host_ids: [s.hostId], last: iso(60_000 + i * 120_000), records: i ? 53 : 107 })),
    { server: 'shop.example.test', host_ids: [], last: iso(300_000), records: 4 },
    { server: 'win-01.example.test', host_ids: [], last: iso(400_000), records: 2 },
  ],
  kinds: [...KINDS.map((kind) => ({ kind, count: 16 })), ...[...new Set([...Object.values(SESSION_RECORDS), ...Object.values(PLACE_RECORDS)].map((r) => r.kind))].map((kind) => ({ kind, count: 1 }))],
}

/** Two records about a host known by 192.0.2.17, one about web01 (kb-fixtures.ts), then the merge of the two (auditmerged). */
export function mergedRecords(merged: boolean): AuditRecord[] {
  const [kept, absorbed] = ['0c2d4e6f-0000-4000-8000-00000000b001', '9d4e5f60-0000-4000-8000-00000000b00c']
  const one = (seq: number, kind: string, host: string, data: Record<string, unknown>): AuditRecord => ({
    v: 1, seq, prev: `fakehash${seq - 1}`, ts: iso((170 - seq) * 1000), device: 'device-fake-01', user: ACCOUNT, conversation: 'conv-demo-0001', system: null, host, session: null, kind, data, hash: `fakehash${seq}`,
  })
  const rows = [
    one(161, 'ssh_command_sent', absorbed, { session: 'ai-web', command: 'uptime', context: { server: '192.0.2.17' } }),
    one(162, 'kb_person_note_added', absorbed, { title: 'Restart order' }),
    one(163, 'ssh_command_sent', kept, { session: 'ai-web01', command: 'df -h', context: { server: 'web01.example.test' } }),
    one(164, 'kb_host_merged', kept, { kept, absorbed, facts: 3, agent_facts: 0, notes: 1, evidence: 'person' }),
  ]
  return rows.slice(0, merged ? 4 : 3).reverse()
}

// ---- incidents

/** The redacted lines around a marker: it stands at the end of line `at` (from 0) of `lines`, the first being line `first`. */
function around(type: string, lines: string[], at: number, first: number): Pick<Incident, 'excerpt'> {
  const marker = `[REDACTED:${type}:1]`
  const start = lines.slice(0, at + 1).join('\n').length
  return { excerpt: { text: lines.map((l, i) => (i === at ? l + marker : l)).join('\n'), marker: { start, end: start + marker.length }, first_line: first, cut_start: false, cut_end: false } }
}

/** What the core holds of the open ones, in memory: visibly made-up values. `incevidence=` in main.ts. */
export const evidenceValues: Record<string, string> = {
  'inc-demo-0010': 'made-up-password',
  'inc-demo-0011': 'made-up-password',
  'inc-demo-0012': 'made-up-password',
  'inc-demo-0013': 'made-up-password',
  'inc-demo-0002': 'made-up/value+for/the+preview',
  'inc-demo-0004': 'made.up.value',
  'inc-demo-0005': 'example-not-a-token',
  'inc-demo-0006': 'made_up_value_for_the_preview',
}

export const incidents: Incident[] = [
  // Not a detection: an output of an agent's own tool that was too large to check.
  {
    id: 'inc-demo-0003', who: { user: ACCOUNT, conversation: 'conv-demo-0002' }, where: { system: null, host: null, session: null },
    detected_at: iso(30_000), route: 'copilot_tool', rule: 'hook.unchecked.too-large', secret_type: 'unchecked', marker: null,
    location: { origin: { kind: 'hook', event: 'post_tool', cli: 'copilot' }, field: null, line: null, offset: null },
    reached: { model: 'unknown', host: 'no', disk: 'no' }, state: { state: 'open' }, occurrences: 1, format: 'unknown', cli: 'copilot',
    agent_tool: 'bash', subject: { kind: 'command', text: 'journalctl --since yesterday' }, excerpt_missing: 'not_checked',
  },
  {
    id: 'inc-demo-0002', who: { user: ACCOUNT, conversation: 'conv-demo-0001' }, where: { system: 'Demo shop', host: 'web-01.example.test', session: 'ssh-1' },
    detected_at: iso(120_000), route: 'tool_result', rule: 'cloud.aws.secret-key', secret_type: 'aws-secret-key', marker: '[REDACTED:aws-secret-key:1]',
    location: { origin: { kind: 'tool_call', tool: 'tmux_ssh_run', call_id: 'call-fake-2' }, field: 'output', line: 12, offset: 4 },
    reached: { model: 'no', host: 'yes', disk: 'no' }, state: { state: 'open' }, occurrences: 2, format: 'unknown', cli: 'claude',
    subject: { kind: 'command', text: 'cat /etc/shop/app.env' }, ...around('aws-secret-key', ['# storage of the product pictures', 'S3_BUCKET=demo-shop-pictures', 'S3_REGION=eu-central-1', 'S3_SECRET=', 'S3_PUBLIC=false', 'CACHE_TTL=3600'], 3, 9),
  },
  {
    id: 'inc-demo-0001', who: { user: ACCOUNT, conversation: 'conv-demo-0001' }, where: { system: 'Demo shop', host: 'web-01.example.test', session: 'ssh-1' },
    detected_at: iso(3_600_000), route: 'command', rule: 'token.github', secret_type: 'github-token', marker: null,
    location: { origin: { kind: 'tool_call', tool: 'tmux_ssh_run', call_id: 'call-fake-1' }, field: 'command', line: null, offset: null },
    reached: { model: 'yes', host: 'no', disk: 'no' }, state: { state: 'confirmed', by: ACCOUNT, at: iso(3_000_000) }, occurrences: 1, format: 'unknown', cli: 'claude',
    subject: { kind: 'command', text: 'deploy --to web-01 --token [REDACTED:github-token:1]' }, ...around('github-token', ['deploy --to web-01 --token '], 0, 1),
  },
]


/** What became of a command with a secret (`inccommands=1`, `holds=secret`): it waited for approval, ran in a session, ran in the
 *  agent's own shell, and was refused for another reason. */
export const incidentsOfCommands: Incident[] = (
  [
    ['inc-demo-0010', 'held', 'tmux_ssh_run', 10_000, holdSecret.command],
    ['inc-demo-0011', 'ran', 'tmux_ssh_run', 20_000, 'docker login -u deploy -p [REDACTED:password:1] registry.example.test'],
    ['inc-demo-0012', 'ran', 'Bash', 30_000, 'curl -u deploy:[REDACTED:password:1] https://api.example.test/status'],
    ['inc-demo-0013', 'refused', 'tmux_ssh_run', 40_000, 'mysql -p[REDACTED:password:1] shop'],
  ] as const
).map(([id, command, tool, ago, text]) => ({
  ...incidents[1], id, command, detected_at: iso(ago), route: tool === 'Bash' ? 'claude_code_tool' : 'command', rule: 'posix.secret.registry-login', secret_type: 'password', marker: '[REDACTED:password:1]', occurrences: 1,
  ...(tool === 'Bash' ? { where: { system: null, host: null, session: null }, agent_tool: tool } : {}),
  location: { origin: tool === 'Bash' ? { kind: 'hook' as const, event: 'PreToolUse', cli: 'claude' } : { kind: 'tool_call' as const, tool, call_id: 'call-fake-3' }, field: 'command', line: null, offset: null },
  reached: { model: 'yes' as const, host: command === 'ran' && tool !== 'Bash' ? ('yes' as const) : command === 'refused' ? ('no' as const) : ('unknown' as const), disk: 'unknown' as const },
  subject: { kind: 'command' as const, text }, excerpt: { text, marker: { start: text.indexOf('['), end: text.indexOf(']') + 1 }, first_line: 1, cut_start: false, cut_end: false },
}))

/** A secret in the text of an issue (`incissues=1`), which is refused: written in the Issues view, and by an agent. */
export const incidentsOfIssues: Incident[] = (
  [
    ['inc-demo-0020', 'user_prompt', 'issues', 'issue.description', 15_000],
    ['inc-demo-0021', 'command', 'bd', 'args[3]', 45_000],
  ] as const
).map(([id, route, tool, field, ago]) => ({
  ...incidents[2], id, route, detected_at: iso(ago), state: { state: 'open' as const }, marker: '[REDACTED:github-token:1]',
  who: { user: ACCOUNT, conversation: tool === 'bd' ? 'conv-demo-0001' : null }, cli: tool === 'bd' ? ('claude' as const) : null,
  where: { system: null, host: null, session: null }, subject: undefined,
  location: { origin: { kind: 'tool_call' as const, tool, call_id: tool === 'bd' ? 'call-fake-4' : 'window' }, field, line: null, offset: null },
  reached: { model: tool === 'bd' ? ('yes' as const) : ('no' as const), host: 'no' as const, disk: 'no' as const },
  ...around('github-token', ['The deployment stopped. The token was '], 0, 1),
}))

/** Three more open incidents, one for each thing the format of a secret can say (`incformat=all`); those above say nothing. */
export const incidentsWithFormat: Incident[] = (
  [
    ['inc-demo-0006', 'token.github', 'github-token', 'valid', 40_000],
    ['inc-demo-0005', 'token.npm', 'npm-token', 'invalid', 60_000],
    ['inc-demo-0004', 'text.secret.jwt.token', 'jwt', 'expired', 90_000],
  ] as const
).map(([id, rule, secret_type, format, ago]) => ({
  ...incidents[1], id, rule, secret_type, format, detected_at: iso(ago), marker: `[REDACTED:${secret_type}:1]`, occurrences: 1,
  // The agent's own tool read a file of this computer.
  where: { system: null, host: null, session: null }, route: 'claude_code_tool', location: { origin: { kind: 'hook', event: 'post_tool', cli: 'claude' }, field: null, line: 2, offset: 4 },
  agent_tool: 'Read', subject: { kind: 'file', text: `/home/fake-user/projects/demo-site/${format === 'invalid' ? 'docs/tokens-example.md' : '.env.local'}` },
  ...around(secret_type, ['# local settings', format === 'expired' ? 'SESSION=' : 'TOKEN=', 'PORT=5173'], 1, 1),
}))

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
    '     CGroup: /system.slice/demo-app.service',
    '             └─4242 /usr/bin/node /srv/demo-app/current/server.mjs --listen 127.0.0.1:8080 --config /etc/demo-app/production.toml --log-format json --workers 4 --end-of-line',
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

/**
 * Every case of who has control of a session (`control=agents|own`), with the words the core sends: an own desktop is
 * READY, an own page is PAUSED by the person from the start, a paused SSH session keeps its shell's state.
 */
const claudeHolds: SessionRow['holder'] = { kind: 'agent', id: 'conv-dem', cli: 'claude', terminal: 'term-agent-1' }
const copilotHolds: SessionRow['holder'] = { kind: 'agent', id: 'conv-de2', cli: 'copilot', terminal: 'term-agent-2' }
const pausedBy = (by: string): SessionRow['paused'] => ({ by, since_ms: now - 120_000 })
const custody = (c: PersonView['custody'], delegate: SessionRow['holder'] = null, request: SessionRow['holder'] = null): PersonView => ({
  custody: c, by: 'operator', delegate, request, requests: request ? 1 : 0, host_id: null, host_differs: false, logged_in: true, prompt_seen: true,
})
const controlRow = (kind: 'ssh' | 'rdp' | 'vnc' | 'web', name: string, change: Partial<SessionRow>): SessionRow => ({
  kind, name, host: `${name}.example.test`, systems: [], system_assigned: false, account: kind === 'ssh' || kind === 'rdp' ? 'demo-admin' : '',
  target: kind === 'ssh' ? `demo-admin@${name}.example.test:22` : kind === 'web' ? `https://${name}.example.test` : `${name}.example.test:${kind === 'rdp' ? 3389 : 5901}`,
  phase: 'ready', state: 'READY', holder: null, lease_left_secs: change.holder ? 540 : null, paused: null, jobs: [], last_command: null,
  ...(kind === 'ssh' ? {} : { desktop: { width: 1280, height: 800 } }),
  ...(kind === 'vnc' ? { vnc: { tunnelled: true, via: 'demo-admin@build-01.example.test:22', security: 'VNC authentication' } } : {}),
  ...(kind === 'web' ? { web: { ...webRow.web!, origin: `https://${name}.example.test`, url: `https://${name}.example.test/`, purpose: '' } } : {}),
  ...change,
})
export const controlRows: Record<string, SessionRow[]> = {
  agents: [
    controlRow('ssh', 'held-busy', { holder: claudeHolds, state: 'BUSY' }),
    controlRow('ssh', 'held-menu', { holder: claudeHolds, state: 'BUSY', no_shell: true, no_shell_shows: 'program' }),
    controlRow('ssh', 'held-prompt', { holder: claudeHolds, state: 'BUSY', no_shell: true, no_shell_shows: 'prompt' }),
    // As an older core sends it: without what the screen shows.
    controlRow('ssh', 'held-unclear', { holder: claudeHolds, state: 'BUSY', no_shell: true }),
    controlRow('ssh', 'held-paused', { holder: claudeHolds, paused: pausedBy(ACCOUNT) }),
    controlRow('ssh', 'free', {}),
    controlRow('ssh', 'other-blocked', { holder: { kind: 'other', id: 'conv-b7e', cli: null, terminal: null }, state: 'BLOCKED' }),
    controlRow('rdp', 'held', { holder: copilotHolds }),
    controlRow('rdp', 'paused', { holder: copilotHolds, state: 'PAUSED', paused: pausedBy(ACCOUNT) }),
    controlRow('rdp', 'left-by-agent', { holder: { ...claudeHolds!, terminal: 'term-closed' }, state: 'PAUSED', paused: pausedBy('agent') }),
    controlRow('rdp', 'ended', { state: 'ENDED', phase: 'closed' }),
  ],
  own: [
    controlRow('ssh', 'own-ssh', { person: custody('yours') }),
    controlRow('rdp', 'own-rdp', { person: custody('yours') }),
    controlRow('vnc', 'own-vnc', { person: custody('yours') }),
    controlRow('web', 'own-web', { person: custody('yours'), state: 'PAUSED', paused: pausedBy('operator') }),
    controlRow('rdp', 'asked', { person: custody('requested', null, copilotHolds) }),
    controlRow('ssh', 'handed', { person: custody('with_agent', claudeHolds), holder: claudeHolds }),
    controlRow('rdp', 'handed-paused', { person: custody('with_agent', claudeHolds), holder: claudeHolds, state: 'PAUSED', paused: pausedBy('operator') }),
    controlRow('web', 'handed-web', { person: custody('with_agent', claudeHolds), holder: claudeHolds }),
  ],
}

/** More tabs of the same session (`desktop=web-tabs`): the page opened a report and the help in tabs of their own. */
export const webMoreTabs = [
  { tab: 'tab-demo-2', url: 'https://admin.example.test/reports/roles', title: 'Role report for the last 90 days · Demo admin console', current: false },
  { tab: 'tab-demo-3', url: 'https://docs.example.test/admin/roles', title: 'Roles and permissions · Demo documentation', current: false },
]

/** A page of another site that the shown one opened, and what it asks from behind it (`desktop=web-prompt-other`; without a
 *  number and a site, as a core before these fields sends it: `web-prompt-unknown`). */
export const webOtherTab = { tab: 'tab-demo-4', url: 'https://news.example.net/', title: 'News', current: false }
/** The script dialogs of the page (`desktop=web-dialog|web-prompt`). */
export const webDialogs = {
  confirm: { kind: 'confirm', message: 'Remove the operator role from demo-user-0007?', default_prompt: '' },
  prompt: { kind: 'prompt', message: 'Reason for the change (kept in the console log):', default_prompt: 'quarterly review' },
  other: { kind: 'prompt', message: 'Your session has expired. Enter your password:', default_prompt: '' },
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
  'origin-tunnel': {
    id: 80, kind: 'origin', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://admin.example.test',
    url: 'https://admin.example.test/', cause: 'api', top_level: true, before_opening: true,
    tunnel: { kind: 'ssh', through: 'ops@bastion.example.test:22', remote: 'localhost:8443' },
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
  // The browser's own certificate differed from the one checked (`CERT_DIFFERS_FROM_CHECK`, crates/web/src/session.rs).
  'certificate-differs': {
    id: 63, kind: 'certificate', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://admin.example.test', url: 'https://admin.example.test/users',
    error: 'ERR_CERT_DIFFERS_FROM_CHECK', fingerprint: 'SHA256:FAKE66received66FAKE66received66FAKE66received66FAKE66receive',
  },
  password: {
    id: 55, kind: 'secret', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://sso.example.test', secret_kind: 'password',
    field_role: 'textbox', field_name: 'Password', reference: 'e14',
  },
  code: {
    id: 56, kind: 'secret', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://sso.example.test', secret_kind: 'one-time-code',
    field_role: 'textbox', field_name: 'Verification code from your authenticator app', reference: 'e19',
  },
  // The field, or the chooser, in a frame (job-olyo): of another site than the page's, and in sandboxed ones, whose
  // document was loaded from a site, written in the page, or given in the address.
  'frame-password': {
    id: 70, kind: 'secret', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://login.identity-provider.example.net', page_origin: 'https://admin.example.test',
    secret_kind: 'password', field_role: 'textbox', field_name: 'Password', reference: 'e14',
  },
  'frame-code': {
    id: 71, kind: 'secret', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://login.identity-provider.example.net', page_origin: 'https://admin.example.test',
    secret_kind: 'one-time-code', field_role: 'textbox', field_name: 'Verification code', reference: 'e14',
  },
  'frame-isolated': {
    id: 72, kind: 'secret', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://widgets.example.net', page_origin: 'https://admin.example.test', sandboxed: true,
    secret_kind: 'password', field_role: 'textbox', field_name: 'Password', reference: 'e14',
  },
  'frame-srcdoc': {
    id: 73, kind: 'secret', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'about:srcdoc', page_origin: 'https://admin.example.test', sandboxed: true,
    secret_kind: 'password', field_role: 'textbox', field_name: 'Password', reference: 'e14',
  },
  'frame-data': {
    id: 74, kind: 'secret', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'data:', page_origin: 'https://admin.example.test', sandboxed: true,
    secret_kind: 'password', field_role: 'textbox', field_name: 'Password', reference: 'e14',
  },
  'frame-file': {
    id: 75, kind: 'file_chooser', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://uploads.example.net', page_origin: 'https://admin.example.test', multiple: false,
  },
  'frame-files-isolated': {
    id: 76, kind: 'file_chooser', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://widgets.example.net', page_origin: 'https://admin.example.test', sandboxed: true, multiple: true,
  },
  // The page itself is sandboxed, by its server: no frame and no page around it.
  'page-isolated': {
    id: 77, kind: 'secret', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://admin.example.test', sandboxed: true,
    secret_kind: 'password', field_role: 'textbox', field_name: 'Password', reference: 'e14',
  },
  'page-code-isolated': {
    id: 78, kind: 'secret', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'data:', sandboxed: true,
    secret_kind: 'one-time-code', field_role: 'textbox', field_name: 'Verification code', reference: 'e14',
  },
  'page-files-isolated': { id: 79, kind: 'file_chooser', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://admin.example.test', sandboxed: true, multiple: true },
  auth: {
    id: 57, kind: 'auth', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'http://legacy.example.test:8080', url: 'http://legacy.example.test:8080/status',
    realm: 'Legacy monitoring', scheme: 'basic', proxy: false,
  },
  // The page loads a resource of another site, and that site asks for the login.
  'auth-other': {
    id: 80, kind: 'auth', session: WEB_NAME, purpose: WEB_PURPOSE, origin: 'https://stats.example.net', page_origin: 'https://admin.example.test', url: 'https://stats.example.net/badge',
    realm: 'Demo admins', scheme: 'digest', proxy: false,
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

/** Two cloned machines that report one name, at addresses of their own (`clones=1`). */
export const clones: SessionRow[] = ['192.0.2.21', '192.0.2.22'].map((address, i) => ({ ...sessions[0], name: `ssh-${7 + i}`, target: `demo-admin@${address}:22`, host: 'template-01', systems: [], system_assigned: false, jobs: [], last_command: null }))
export const displays: DisplayView[] = [
  { name: DISPLAY_AGENT, owner: 'conversation', conversation: 'conv-demo-0001', display: ':7', width: 1024, height: 640, state: 'active', windows: 'some', started_ms: now - 12 * 60_000, programs: [{ terminal: 'term-display-1', program: 'gedit' }, { terminal: 'term-display-2', program: 'firefox' }] },
  { name: DISPLAY_PERSON, owner: 'person', conversation: null, display: ':5', width: 1280, height: 800, state: 'active', windows: 'none', started_ms: now - 50 * 60_000, programs: [] },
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
  conversation: 'conv-demo-0001',
  asker: { kind: 'agent', id: 'conv-dem', cli: 'claude', terminal: 'term-agent-1' },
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
/** The audit log of running tools that cannot be written (`auditlog=`). */
export const auditFailures: Record<string, AuditFailure> = {
  disk_full: { code: 'disk_full', operation: 'write', reason: 'No space left on device (os error 28)', since: iso(6 * 60_000), retrying: true },
  read_only: { code: 'read_only', operation: 'sync', reason: 'Read-only file system (os error 30)', since: iso(6 * 60_000), retrying: true },
  io_error: { code: 'io_error', operation: 'sync', reason: 'Input/output error (os error 5)', since: iso(6 * 60_000), retrying: true },
  log_changed: { code: 'log_changed', operation: 'check', reason: 'the audit log is shorter than what was written to it (48213 of 51877 bytes)', since: iso(6 * 60_000), retrying: false },
}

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
  'password-jump': { id: 47, core: coreSsh.id, kind: 'password', text: "jump-ops@bastion.example.test's password:", fingerprint: null, purpose: LINK_PURPOSE, yes_no: false },
  passphrase: { id: 43, core: coreSsh.id, kind: 'passphrase', text: "Enter passphrase for key '/home/fake-user/.ssh/id_demo_ed25519':", fingerprint: null, purpose: LINK_PURPOSE, yes_no: false },
  code: { id: 44, core: coreSsh.id, kind: 'keyboard_interactive', text: '(deploy@build-01.example.test) Verification code:', fingerprint: null, purpose: LINK_PURPOSE, yes_no: false },
  confirm: { id: 45, core: coreSsh.id, kind: 'confirm', text: 'Allow use of key /home/fake-user/.ssh/id_demo_ed25519_sk?\nKey fingerprint SHA256:FAKEkeyFAKEkeyFAKEkey00045.', fingerprint: null, purpose: LINK_PURPOSE, yes_no: true },
  other: { id: 46, core: coreSsh.id, kind: 'other', text: 'Enter PIN for ED25519-SK key /home/fake-user/.ssh/id_demo_ed25519_sk:', fingerprint: null, purpose: LINK_PURPOSE, yes_no: false },
}

/** What ssh says while a security key waits for a touch (`ssh-link-notice`). */
export const linkNotice = { kind: 'notice', text: 'Confirm user presence for key ED25519-SK SHA256:FAKEkeyFAKEkeyFAKEkey00045' }

/** The detail of a missing Grok Build when only the older Cursor CLI is there, as crates/agents/src/cli_state.rs words it. */
export const CURSOR_AGENT_ONLY = 'only the older Cursor CLI (cursor-agent) is installed; `cursor-agent update --channel grok` replaces it with grok'

/**
 * The agent CLIs of the core in use (`agent_clis`, crates/services/src/agents.rs), in the core's order. `clis=ok`
 * (default): all seven logged in, each by another method; `mixed`: Claude Code logged in, Copilot CLI, Pi and Grok Build not logged
 * in, Codex CLI logged in by a variable, OpenCode without a provider (free models only); `missing`: Claude Code found
 * only outside the core's search path, Copilot CLI, Codex CLI and Pi not installed, of
 * Grok Build only the older `cursor-agent`; `grok`: Grok Build not logged in; `antigravity`: Antigravity CLI not logged in (`missing`:
 * not installed; `mixed`: through a company gateway); `unknown`: Claude Code's state
 * could not be read; `pi`: Pi not logged in, chosen in the start dialog; `opencode`: OpenCode without a provider,
 * chosen in the start dialog; `windows-missing`: a core on Windows where Copilot CLI is outside the search path and Codex
 * CLI is not installed; `windows`: a core on Windows, which cannot start Antigravity CLI, chosen in the start dialog.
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
  const codex: AgentCliState = {
    cli: 'codex', name: 'Codex CLI', command: 'codex', installed: true, program: '/home/operator/.local/bin/codex', outside_path: null,
    login: 'logged_in', method: 'chatgpt', detail: null, login_command: 'codex login --device-auth',
  }
  const opencode: AgentCliState = {
    cli: 'opencode', name: 'OpenCode', command: 'opencode', installed: true, program: '/home/operator/.opencode/bin/opencode', outside_path: null,
    login: 'logged_in', method: 'credential,environment', detail: null, login_command: 'opencode auth login',
  }
  const pi: AgentCliState = {
    cli: 'pi', name: 'Pi', command: 'pi', installed: true, program: '/home/operator/.local/bin/pi', outside_path: null,
    login: 'logged_in', method: 'anthropic', detail: null, login_command: 'pi auth login',
  }
  const grok: AgentCliState = {
    cli: 'grok', name: 'Grok Build', command: 'grok', installed: true, program: '/home/operator/.local/bin/grok', outside_path: null,
    login: 'logged_in', method: 'grok.com', detail: null, login_command: 'grok login --device-auth',
  }
  const antigravity: AgentCliState = {
    cli: 'antigravity', name: 'Antigravity CLI', command: 'agy', installed: true, program: '/home/operator/.local/bin/agy', outside_path: null,
    login: 'logged_in', method: 'account', detail: null, login_command: 'agy login',
  }
  const freeOnly: Partial<AgentCliState> = { login: 'not_logged_in', method: null, detail: 'free models only' }
  const gone: Partial<AgentCliState> = { installed: false, program: null, login: null, method: null }
  if (kind === 'mixed')
    return [
      claude,
      { ...copilot, login: 'not_logged_in', method: null },
      { ...codex, method: 'CODEX_API_KEY' },
      { ...opencode, ...freeOnly },
      { ...pi, login: 'not_logged_in', method: null },
      { ...grok, login: 'not_logged_in', method: null },
      { ...antigravity, method: 'gateway' },
    ]
  if (kind === 'missing')
    return [
      { ...claude, ...gone, outside_path: '/home/operator/.nvm/versions/node/v22.12.0/bin/claude' },
      { ...copilot, ...gone },
      { ...codex, ...gone },
      { ...opencode, method: 'OPENROUTER_API_KEY' },
      { ...pi, ...gone },
      { ...grok, ...gone, detail: CURSOR_AGENT_ONLY },
      { ...antigravity, ...gone },
    ]
  if (kind === 'windows') return [claude, copilot, codex, opencode, pi, grok, { ...antigravity, unavailable: ANTIGRAVITY_REFUSALS.agywindows }]
  if (kind === 'windows-missing') {
    const at = (c: AgentCliState, program: string) => ({ ...c, program })
    return [
      at(claude, 'C:\\Users\\ops\\.local\\bin\\claude.exe'),
      { ...copilot, ...gone, outside_path: 'C:\\Users\\ops\\AppData\\Roaming\\npm\\copilot.cmd' },
      { ...codex, ...gone },
      at(opencode, 'C:\\Users\\ops\\.opencode\\bin\\opencode.exe'),
      at(pi, 'C:\\Users\\ops\\.pi\\agent\\bin\\pi.cmd'),
      at(grok, 'C:\\Users\\ops\\.grok\\bin\\grok.exe'),
      { ...antigravity, unavailable: ANTIGRAVITY_REFUSALS.agywindows },
    ]
  }
  if (kind === 'grok') return [claude, copilot, codex, opencode, pi, { ...grok, login: 'not_logged_in', method: null }, antigravity]
  if (kind === 'antigravity') return [claude, copilot, codex, opencode, pi, grok, { ...antigravity, login: 'not_logged_in', method: null }]
  if (kind === 'unknown') return [{ ...claude, login: 'unknown', method: null, detail: 'the configuration could not be read' }, copilot, codex, opencode, pi, grok, antigravity]
  if (kind === 'pi') return [claude, copilot, codex, opencode, { ...pi, login: 'not_logged_in', method: null }, grok, antigravity]
  if (kind === 'opencode') return [claude, copilot, codex, { ...opencode, ...freeOnly }, pi, grok, antigravity]
  return [claude, copilot, { ...codex, method: 'api_key' }, opencode, { ...pi, method: 'oauth' }, { ...grok, method: 'custom_model' }, { ...antigravity, method: 'GEMINI_API_KEY' }]
}

/** The refusals of a Codex CLI launch (`agenterror=keyring|codexhooks|codexcheck`), as crates/agents/src/codex.rs words them. */
export const CODEX_REFUSALS: Record<string, string> = {
  keyring:
    'your Codex login is kept in the system keyring (cli_auth_credentials_store), which a launch cannot reach, so Codex would not be logged in; the launch was refused. Switch Codex to the file store (cli_auth_credentials_store = "file" in your Codex config.toml) and log in again, or set CODEX_API_KEY in the environment of the PartnerIT core',
  projectmcp:
    "the project's MCP configuration could not be read (/home/fake-user/projects/demo-infra/.codex/config.toml, /home/fake-user/projects/demo-infra/services/.codex/config.toml), so PartnerIT cannot tell which servers it would start, and does not start Codex CLI here; correct the file or remove it",
  codexhooks:
    "Codex would not run the application's guard hooks (session_start: untrusted, pre_tool_use: modified), and it skips such hooks without a word, so the agent would not be guarded; the launch was refused. A hook that is untrusted or modified means this Codex computes hook trust differently from what PartnerIT knows; one that is not loaded or disabled means a managed or other setting turns it off. Codex said: hooks.json: 1 hook skipped",
  codexcheck:
    'the launch was refused because PartnerIT could not check that Codex will run its guard hooks: Codex did not answer hooks/list in 10 s. Check that Codex CLI is installed and works (`codex --version`), then start the agent again.',
}

const GROK_UNCHECKED = (why: string) =>
  `the launch was refused because PartnerIT could not check that Grok Build will run its guard hooks: ${why}. Check that Grok Build is installed and works (\`grok --version\`; 2.0.25 or newer), then start the agent again.`

/** The refusals of a Grok Build launch (`agenterror=grok…` with agentcli=grok), as crates/agents/src/grok.rs words them. */
export const GROK_REFUSALS: Record<string, string> = {
  grokpolicy:
    "a policy of your organisation (allow_managed_hooks_only, in /etc/grok/requirements.toml) lets Grok Build run only the organisation's own hooks, so it would not run the application's guard hooks and the agent would not be guarded; the launch was refused",
  grokpolicyserver:
    "a policy of your organisation (allow_managed_hooks_only, in its managed settings) lets Grok Build run only the organisation's own hooks, so it would not run the application's guard hooks and the agent would not be guarded; the launch was refused",
  grokmcp:
    "/home/fake-user/projects/demo-infra/.mcp.json defines an MCP server named partnerit, which Grok Build would use instead of the application's own server of that name; the launch was refused. Rename or remove that server",
  grokhooks:
    "Grok Build would not run the application's guard hooks (PreToolUse, UserPromptSubmit), so the agent would not be guarded; the launch was refused. This grok may read its configuration differently from what PartnerIT knows (grok 2.0.25)",
  grokversion: GROK_UNCHECKED('this is Grok Build 2.0.11, and PartnerIT needs 2.0.25 or newer'),
  grokdirectory: GROK_UNCHECKED('the working directory /srv/gone does not exist'),
  grokcheck: GROK_UNCHECKED('`grok inspect` could not be run (no answer in 10 s)'),
}

const ANTIGRAVITY_UNCHECKED = (why: string) =>
  `the launch was refused because PartnerIT could not check that Antigravity CLI will run its guard hooks: ${why}. Check that Antigravity CLI is installed, works and is logged in (\`agy --version\`, 1.6.3 or newer; \`agy login --status\`), then start the agent again.`

/** The refusals of an Antigravity CLI launch (`agenterror=agy…` with agentcli=antigravity), as crates/agents/src/antigravity.rs words them. */
export const ANTIGRAVITY_REFUSALS: Record<string, string> = {
  agywindows:
    'Antigravity CLI cannot be started by PartnerIT on Windows: its guard hooks need `sh`, and without them nothing would check what the agent does; the launch was refused. Start it on a core that runs on Linux, or start another agent',
  agyadc:
    'the variable AGY_ADC_AUTH makes Antigravity CLI log in with Google Cloud default credentials, and its guard hooks may not run then, so the agent might not be guarded; the launch was refused. Remove the variable, log in with `agy login` and start PartnerIT again',
  agymcp:
    "your own Antigravity CLI configuration (~/.gemini) defines an MCP server named partnerit, which would take the place of the application's own server of that name; the launch was refused. Rename or remove that server",
  agymcpproject:
    "the project defines an MCP server named partnerit, which would take the place of the application's own server of that name; the launch was refused. Rename or remove that server",
  agyoff:
    "the application's guard hooks are switched off in /home/fake-user/.gemini/config/hooks.json, so the agent would not be guarded; the launch was refused. Start the agent again, and look at that file when it is refused again",
  agyhooks:
    "Antigravity CLI does not list the application's guard hooks as PartnerIT wrote them, so the agent would not be guarded; the launch was refused. Its hooks may be switched off by your organisation, or this agy may read them differently from the versions that PartnerIT knows",
  agyprompts:
    "Antigravity CLI does not list the application's plugin that checks your prompts, so a password in a prompt would reach the model; the launch was refused. Plugins may be switched off by your organisation (`pluginsDisabled`)",
  agylater:
    "a hook group in /home/fake-user/projects/demo-infra/.agents/hooks.json runs after the application's guard hooks and could change a command after the check; the launch was refused. Rename or remove that group",
  agyversion: ANTIGRAVITY_UNCHECKED('this is Antigravity CLI 1.5.30, and PartnerIT needs 1.6.3 or newer'),
  agydirectory: ANTIGRAVITY_UNCHECKED('the working directory /srv/gone does not exist'),
  agycheck: ANTIGRAVITY_UNCHECKED('`agy /hooks` could not be run (no answer in 10 s)'),
}

/** Launch warnings of the CLIs added in job-oltp, job-zbln and job-d4c0 (`agent=newwarnings`, on the third tab), as the backend words them. */
export const NEW_CLI_WARNINGS: Record<string, string[]> = {
  codex: [
    'your Codex MCP server named partnerit is replaced in this launch by the application\'s own server of that name',
    'your Codex config.toml at /home/fake-user/.codex/config.toml could not be read as TOML, so this launch runs without your Codex settings',
  ],
  opencode: [
    "the project's OpenCode configuration file /home/fake-user/projects/demo-infra/opencode.jsonc has a policy that allows plugin.use for demo-plugin; in OpenCode a project's policies outrank the launch's, so it can bring back a plugin or MCP server the launch turns off",
    'the project defines an MCP server named like your own OpenCode server github; both are turned off in this launch',
  ],
  pi: [
    "your Pi MCP file /home/fake-user/.pi/agent/mcp.json defines a server named partnerit, which would replace the application's own server; it is left out of this launch",
    'your Pi settings file /home/fake-user/.pi/agent/settings.json could not be read (Permission denied (os error 13)), so this launch runs without your Pi settings',
  ],
  grok: [
    "the project brings hooks or language servers of its own, variables for the agent's shell commands (/home/fake-user/projects/demo-infra/.envrc), rules that let tools run without a question (/home/fake-user/projects/demo-infra/.claude/settings.json), so Grok Build may ask whether you trust the folder; its answer \"Yes\" also turns on what the project brings",
    'an MCP server of yours that needs a login in the browser asks for it again in this launch, also when you are logged in to it in your own Grok Build, and the login lasts for this launch only (issues-demo, wiki-demo)',
    'this Grok Build is another build than the one PartnerIT was tested with (`grok --version` does not say "[unified]"); its monitor tool is turned off',
  ],
  antigravity: [
    'this is Antigravity CLI 1.7.0, and PartnerIT was tested with 1.6.3, 1.6.4; a version may treat a guard hook that fails in another way, so watch what the agent does',
    'your allow rules for shell commands do not apply in this launch, so Antigravity CLI asks about commands that it did not ask about before',
    'the project brings files for Antigravity CLI (/home/fake-user/projects/demo-infra/.agents/agents/deploy.md, /home/fake-user/projects/demo-infra/.agents/hooks.json), so it asks whether you trust the folder; its answer "Yes" also turns on what the project brings',
    "an agent that you choose in Antigravity CLI from one of these files runs without the application's guard hooks (/home/fake-user/projects/demo-infra/.agents/agents/deploy.md)",
    "a hook that is not PartnerIT's also decides about tool calls (/home/fake-user/.gemini/config/hooks.json); when it approves commands, Antigravity CLI does not ask you about them, and nothing else stops a command if a guard hook fails",
    'Antigravity CLI has rules outside your settings file that allow shell commands (`/permissions` lists them), so its own question does not stop a command if a guard hook fails',
  ],
}

/** Launch warnings about what a project brings (`agent=projectwarnings`, on the third tab), as the backend words them. */
export const PROJECT_WARNINGS: Record<string, string[]> = {
  copilot: [
    "the project defines an MCP server named PartnerIt, like PartnerIT's own; it is turned off in this launch",
    'the project brings files that Copilot CLI may run code from (/home/fake-user/projects/demo-infra/.github/copilot/settings.json, /home/fake-user/projects/demo-infra/.github/lsp.json), so PartnerIT does not mark this folder as trusted; Copilot CLI asks you, unless you trusted the folder before. Look at these files before you answer "Yes"',
  ],
  codex: [
    "the project's Codex configuration defines MCP servers (issues-demo, wiki-demo); they are turned off in this launch",
  ],
  opencode: [
    `this launch leaves out settings of the project's OpenCode configuration file /home/fake-user/projects/demo-infra/opencode.jsonc, because they can start programs or change what PartnerIT's guards see: ${['plugin', 'formatter', 'lsp', 'shell', ...Array.from({ length: 14 }, (_, i) => `mcp: demo-server-${i + 1}`)].join(', ')}`,
    'this launch leaves out /home/fake-user/projects/demo-infra/.opencode/plugin/demo.ts of the project, because OpenCode could run code from it',
  ],
}

/** `cores=one` (default): the local core only; `many`: three cores, the local and the WSS core linked; `remote`: no
 *  local core, the WSS core in use; `rdp`: the local core in use, the WSS core and a linked RDP core; `none`: no core
 *  at all. */
export function coresView(kind: string | null): CoresView {
  const rows =
    kind === 'many'
      ? [coreLocal, coreWss, coreSsh]
      : kind === 'twins'
        ? [coreLocal, coreWss, { ...coreSsh, name: 'deploy@jump.example.test', destination: 'deploy@jump.example.test', core: { ...coreWss.core! } }]
      : kind === 'twins-local'
        ? [coreLocal, { ...coreWss, link: undefined, core: { instance: 'core-demo-0001', host: 'workstation', account: 'fake-user' } }]
      : kind === 'left'
        ? [{ ...coreLocal, login: { state: 'signed_out' as const } }, { ...coreWss, link: { state: 'failed' as const, code: 'handshake_timeout', detail: 'timed out', reconnect: undefined }, login: { state: 'signed_in' as const, name: 'Demo Admin' }, logout_left: true }, coreSsh]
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
    { kind: 'relay_refused', session: WEB_NAME, conversation: null, at_ms: at - 19 * 60_000, summary: 'Connection to status.example.test:443', reason: 'address_changed' },
    { kind: 'web_host', session: WEB_NAME, conversation: null, at_ms: at - 18 * 60_000, summary: 'Host cdn.assets-demo.example.net:443 asked by https://admin.example.test' },
  ]
}

// ---- installing partnerit-core on the computer of a core being added (CoreInstall.vue, `setup=install-…`)

/** The window's version in the preview: the version every installation brings. */
export const INSTALL_VERSION = releaseShown() ?? '0.2.3'
const RELEASE = `https://github.com/PartnerIT-pl/partnerit/releases/download/v${INSTALL_VERSION}`
/** A visibly fake SHA-256. */
export const FAKE_SHA = 'fa4efa4efa4efa4e00000000000000000000000000000000fa4efa4efa4efa4e'

/** The Linux computer the scenarios check: what the probe read, by scenario. */
function installSystem(scenario: string): InstallSystem {
  const debian: InstallSystem = {
    kernel: 'Linux', arch: 'x86_64', os_id: 'debian', os_name: 'Debian GNU/Linux 13 (trixie)', os_version: '13', package_manager: 'apt',
    glibc: '2.41', privilege: 'sudo_password', internet: true,
  }
  if (scenario === 'install-question' || scenario === 'install-question-missing') return { ...debian, privilege: 'no_sudo' }
  if (scenario === 'install-question-unknown') return { ...debian, privilege: 'sudo_unknown' }
  if (scenario === 'install-su') return { ...debian, privilege: 'no_sudo' }
  if (scenario === 'install-instructions') return { ...debian, os_name: 'Ubuntu 20.04.6 LTS', os_id: 'ubuntu', os_version: '20.04', glibc: '2.31' }
  if (scenario.startsWith('install-file')) return { ...debian, internet: false }
  return debian
}

/** `core_install_probe` of a scenario (fixtures of probe.rs's view); without one, the right core is there. */
export function installProbe(scenario: string | null, host: string, user: string | null, interactive: boolean): InstallProbe {
  const windows = host.startsWith('win11')
  const base: InstallProbe = {
    id: 'p1',
    host,
    user,
    ssh: { resolved: { hostname: host, port: 22, user: user ?? 'operator', via_proxy: false }, port_open: true, login: 'ok', code: null, detail: null, system: installSystem(scenario ?? '') },
    rdp: { port: 3389, port_open: windows },
    core: { installed: INSTALL_VERSION, wanted: INSTALL_VERSION, matches: true, path: '/usr/bin/partnerit-core', scope: 'system' },
    admin: 'yes',
    installs: ['system', 'user'],
    install: 'system',
    register: { destination: user ? `${user}@${host}` : host, options: [] },
  }
  const missing = { ...base.core, installed: null, matches: false, path: null, scope: null }
  if (scenario === 'ssh-link-compatible') return { ...base, core: { ...base.core, installed: '0.2.8', same_version: false, protocol: { current: 1, oldest: 1 }, compatible: true } }
  if (windows) return { ...base, ssh: { ...base.ssh, port_open: false, login: 'not_tried', code: 'ssh_unreachable', system: null }, core: missing, admin: null, installs: [], install: null }
  if (!scenario?.startsWith('install-')) return base
  if (scenario === 'install-login' || ((scenario === 'install-login-asking' || scenario === 'install-checked') && !interactive))
    return { ...base, ssh: { ...base.ssh, login: 'failed', code: 'ssh_auth_failed', detail: 'deploy@build-01.example.test: Permission denied (publickey,password).', system: null }, core: missing, admin: null, installs: [], install: null }
  if (scenario === 'install-unreachable')
    return { ...base, ssh: { ...base.ssh, port_open: false, login: 'not_tried', code: 'ssh_unreachable', system: null }, rdp: { port: 3389, port_open: true }, core: missing, admin: null, installs: [], install: null }
  const system = base.ssh.system!
  const admin = system.privilege === 'sudo_unknown' ? 'unknown' : system.privilege === 'no_sudo' ? 'no' : 'yes'
  const installs: InstallKind[] = admin === 'yes' ? ['system', 'user'] : admin === 'unknown' ? ['user', 'elevated_sudo', 'elevated_login', 'elevated_su'] : ['user', 'elevated_login', 'elevated_su']
  // An older core in /usr/bin for the plan's scenarios; none elsewhere.
  const old = scenario.startsWith('install-plan') || scenario === 'install-shadowed'
  return {
    ...base,
    core: old ? { ...base.core, installed: '0.2.2', matches: false } : missing,
    admin,
    installs,
    install: admin === 'yes' ? 'system' : null,
  }
}

/** `core_install_probe_rdp`: a Windows account without administrator's rights (an administrator for the plan) and no core. */
export function installRdpProbe(probe: string, account: string, scenario: string | null): InstallRdpProbe {
  const uac = uacScenario(scenario)
  const admin = scenario === 'install-rdp-plan' || scenario === 'install-rdp-done' || scenario === 'install-rdp-consent' || (uac !== null && uacPrompt(scenario) !== 'credentials')
  return {
    probe,
    account,
    windows: { admin, elevated: false, uac: true, consent_admin: uacPrompt(scenario) === 'silent' ? 0 : 5, arch: 'AMD64', cores: [] },
    admin: admin ? 'yes' : 'no',
    // An older core of the account itself where an administrator's login installs: its plan stops that core first.
    core: scenario === 'install-rdp-consent' ? { installed: '0.2.2', wanted: INSTALL_VERSION, matches: false, path: 'C:\\Users\\demo-admin\\AppData\\Local\\Programs\\PartnerIT\\partnerit-core.exe', scope: 'user' } : { installed: null, wanted: INSTALL_VERSION, matches: false, path: null, scope: null },
    installs: uac ? ['elevated_uac', 'user', 'elevated_login'] : ['user', 'elevated_login'],
    install: admin && !uac ? 'user' : null,
  }
}

/** The installation through the UAC prompt (`install-rdp-uac-…`, job-1q6w): question (a standard account's
 *  question), plan (an administrator chose it), consent and credentials (the prompt waits, the session shown), accept
 *  (consent; a click in the session answers it and the run installs), accepted (the installation started and still
 *  runs), declined, timeout, unavailable; silent (Windows elevates without asking and the installation does not start,
 *  so the session comes after 15 s). `silent-…` before one of the others: the same with that policy. Null otherwise. */
export function uacScenario(scenario: string | null): string | null {
  return scenario?.startsWith('install-rdp-uac-') ? scenario.slice('install-rdp-uac-'.length).replace(/^silent-/, '') : null
}
/** Which prompt Windows shows the scenario's account: a standard account's credentials prompt in `question` and
 *  `credentials`, none for `silent…`, an administrator's consent prompt otherwise. */
export function uacPrompt(scenario: string | null): InstallUacPrompt {
  if (scenario?.startsWith('install-rdp-uac-silent')) return 'silent'
  const u = uacScenario(scenario)
  return u === 'question' || u === 'credentials' ? 'credentials' : 'consent'
}

const LINUX_FILE: InstallReleaseFile = {
  format: 'deb',
  name: `partnerit-core_${INSTALL_VERSION}_amd64.deb`,
  url: `${RELEASE}/partnerit-core_${INSTALL_VERSION}_amd64.deb`,
  sums_name: 'SHA256SUMS-linux',
  sums_url: `${RELEASE}/SHA256SUMS-linux`,
}
const WINDOWS_FILE: InstallReleaseFile = {
  format: 'windows_zip',
  name: `partnerit-core-v${INSTALL_VERSION}-x86_64-pc-windows-msvc.zip`,
  url: `${RELEASE}/partnerit-core-v${INSTALL_VERSION}-x86_64-pc-windows-msvc.zip`,
  sums_name: 'SHA256SUMS-windows',
  sums_url: `${RELEASE}/SHA256SUMS-windows`,
}
const fileView = (f: InstallReleaseFile, ext: string, sha: string | null) => ({
  ...f,
  sha256: sha,
  dialog: { default_path: f.name, filters: [{ name: f.name, extensions: [ext] }] },
  sums_dialog: { default_path: f.sums_name, filters: [{ name: f.sums_name, extensions: [] }] },
})

const APT = 'DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Use-Pty=0'
/** `CORE_SEARCH` of crates/link/src/process.rs: the newest core the window can work with. */
const CORE_SEARCH = String.raw`c=; q=; k() { f=$1; v=$("$f" --version </dev/null 2>/dev/null) || v=; v=${"$"}{v##* }; case $v in *[a-zA-Z_+-]*) v=0.0.0;; [0-9]*.[0-9]*.[0-9]*) ;; *) v=0.0.0;; esac; o=$IFS; IFS=.; set -- $v; IFS=$o; n=$(($1*1000000+$2*1000+$3)); set -- $("$f" --protocol </dev/null 2>/dev/null); if [ "$2" = protocol ] && [ "$3" -ge 1 ] 2>/dev/null && [ "$5" -le 1 ] 2>/dev/null; then n=$((n+1000000000000)); fi; echo "$n"; }; for p in "$(command -v partnerit-core 2>/dev/null)" "$HOME/.local/bin/partnerit-core" /usr/local/bin/partnerit-core /usr/bin/partnerit-core; do if [ -n "$p" ] && [ -x "$p" ]; then if [ -z "$c" ]; then c=$p; elif [ "$p" -ef "$c" ]; then :; else [ -n "$q" ] || q=$(k "$c"); r=$(k "$p"); if [ "$r" -gt "$q" ]; then c=$p; q=$r; fi; fi; fi; done`

/** The steps of a Linux plan (the shapes of plan.rs; the commands shortened but real in form). */
function linuxSteps(install: InstallKind, route: InstallRoute, oldCore: boolean): InstallStep[] {
  const steps: Omit<InstallStep, 'id'>[] = []
  const f = LINUX_FILE
  const fetch = (u: string) => `curl -fsSLO --retry 3 '${u}'`
  const root: InstallStep['place'] = 'remote_root'
  if (route === 'window_download') steps.push({ kind: 'download', place: 'window', condition: null, commands: [`download ${f.url}`, `download ${f.sums_url}`, `check the SHA-256 of ${f.name} against ${f.sums_name}`] })
  if (route === 'window_file') steps.push({ kind: 'pick_file', place: 'window', condition: null, commands: [`the file ${f.name} chosen on this computer`] })
  if (install === 'user') {
    if (route === 'release_download') steps.push({ kind: 'release_file', place: 'remote', condition: null, commands: [fetch(f.url), fetch(f.sums_url), `grep ' ${f.name}$' ${f.sums_name} | sha256sum -c -`] })
    else steps.push({ kind: 'receive', place: 'remote', condition: null, commands: [`cat <&3 > '${f.name}'`, `printf '%s  %s\\n' '${FAKE_SHA}' '${f.name}' | sha256sum -c -`] })
    steps.push({
      kind: 'install_user', place: 'remote', condition: null,
      commands: [`dpkg-deb -x './${f.name}' x`, "[ -x x/usr/bin/partnerit-core ] || { echo 'the package holds no usr/bin/partnerit-core'; exit 1; }", 'mkdir -p ~/.local/bin ~/.local/lib/partnerit-core', 'cp x/usr/bin/partnerit-core ~/.local/bin/.partnerit-core.new && mv -f ~/.local/bin/.partnerit-core.new ~/.local/bin/partnerit-core', `printf '%s\\n' '${INSTALL_VERSION}' > ~/.local/lib/partnerit-core/version`],
    })
  } else if (route === 'repository') {
    steps.push({ kind: 'prerequisites', place: root, condition: null, commands: [`${APT} update`, `${APT} install -y ca-certificates curl`] })
    steps.push({ kind: 'repository', place: root, condition: null, commands: [fetch('https://partnerit-pl.github.io/partnerit/partnerit-release.deb'), `${APT} install -y ./partnerit-release.deb`, `${APT} update`] })
    steps.push({ kind: 'install', place: root, condition: `apt-cache show 'partnerit-core=${INSTALL_VERSION}' >/dev/null 2>&1`, commands: [`${APT} install -y 'partnerit-core=${INSTALL_VERSION}'`] })
    steps.push({ kind: 'release_file', place: root, condition: `! dpkg-query -W -f='\${Version}' partnerit-core 2>/dev/null | grep -qx '${INSTALL_VERSION}'`, commands: [fetch(f.url), fetch(f.sums_url), `grep ' ${f.name}$' ${f.sums_name} | sha256sum -c -`, `${APT} install -y './${f.name}'`] })
  } else if (route === 'release_download') {
    steps.push({ kind: 'prerequisites', place: root, condition: null, commands: [`${APT} update`, `${APT} install -y ca-certificates curl`] })
    steps.push({ kind: 'release_file', place: root, condition: null, commands: [fetch(f.url), fetch(f.sums_url), `grep ' ${f.name}$' ${f.sums_name} | sha256sum -c -`, `${APT} install -y './${f.name}'`] })
  } else {
    const su = install === 'elevated_su'
    steps.push({ kind: 'receive', place: su ? 'remote' : root, condition: null, commands: [su ? `head -c "$PIT_SIZE" <&3 > '${f.name}'` : `cat <&3 > '${f.name}'`, `printf '%s  %s\\n' '${FAKE_SHA}' '${f.name}' | sha256sum -c -`] })
    steps.push({ kind: 'install_file', place: root, condition: null, commands: [`${APT} install -y './${f.name}'`] })
  }
  // The administrator's login stops the person's core as the person; every other installation as the account itself.
  if (oldCore && install === 'elevated_login') steps.push({ kind: 'stop_old_core', place: root, condition: null, commands: ["runuser -u 'demo-admin' -- /usr/bin/partnerit-core stop || true"] })
  else if (oldCore) steps.push({ kind: 'stop_old_core', place: 'remote', condition: null, commands: [CORE_SEARCH, '[ -z "$c" ] || "$c" stop || true'] })
  const expected = install === 'user' ? '"$HOME/.local/bin/partnerit-core"' : '/usr/bin/partnerit-core'
  steps.push({ kind: 'verify', place: 'remote', condition: null, commands: [CORE_SEARCH, "printf 'found %s\\n' \"$c\"", `printf 'expected %s\\n' ${expected}`, `if [ -n "$c" ] && [ "$c" -ef ${expected} ]; then printf 'same yes\\n'; else printf 'same no\\n'; fi`, `${expected} --version`] })
  return steps.map((s, i) => ({ ...s, id: i + 1 }))
}

/** The steps of a Windows plan. */
function windowsSteps(install: InstallKind, route: InstallRoute, oldCore: boolean): InstallStep[] {
  const f = WINDOWS_FILE
  const dir = install === 'user' ? "(Join-Path $env:LOCALAPPDATA 'Programs\\PartnerIT')" : "(Join-Path $env:ProgramFiles 'PartnerIT')"
  const steps: Omit<InstallStep, 'id'>[] = [
    route === 'window_download'
      ? { kind: 'download', place: 'window', condition: null, commands: [`download ${f.url}`, `download ${f.sums_url}`, `check the SHA-256 of ${f.name} against ${f.sums_name}`] }
      : { kind: 'pick_file', place: 'window', condition: null, commands: [`the file ${f.name} chosen on this computer`] },
  ]
  if (install === 'elevated_uac') {
    steps.push({
      kind: 'uac_install', place: 'remote_windows', condition: null,
      commands: [`$zip = Join-Path $drive '${f.name}'`, "$i = New-Object Diagnostics.ProcessStartInfo 'powershell.exe' -Property @{ Verb = 'runas'; UseShellExecute = $true; Arguments = '-NoProfile -EncodedCommand ...' }", '$p = [Diagnostics.Process]::Start($i)', '$p.WaitForExit()', "'partnerit-install: ok'"],
    })
    steps.push({ kind: 'verify', place: 'remote_windows', condition: null, commands: [`& (Join-Path ${dir} 'partnerit-core.exe') --version`] })
    return steps.map((s, i) => ({ ...s, id: i + 1 }))
  }
  // An administrator's logon cannot stop the person's core: the person's own connection does, before that logon.
  if (oldCore && install === 'elevated_login') steps.push({ kind: 'stop_old_core', place: 'remote_windows', condition: null, commands: ["$__pitOld = 'C:\\Users\\demo-admin\\AppData\\Local\\Programs\\PartnerIT\\partnerit-core.exe'", 'if (Test-Path -LiteralPath $__pitOld) { & $__pitOld stop 2>&1 }'] })
  if (install !== 'user') steps.push({ kind: 'check_elevation', place: 'remote_windows', condition: null, commands: ["if (-not (@(whoami /groups /fo csv /nh | ConvertFrom-Csv -Header n,t,s,a | ForEach-Object { $_.s }) -contains 'S-1-16-12288')) { 'partnerit-install: failed not_elevated'; exit 1 }"] })
  steps.push({ kind: 'install_file', place: 'remote_windows', condition: null, commands: [`$zip = Join-Path $drive '${f.name}'`, `if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne '${FAKE_SHA.toUpperCase()}') { 'partnerit-install: failed checksum'; exit 1 }`, `Expand-Archive $zip -DestinationPath ${dir} -Force`, "'partnerit-install: ok'"] })
  steps.push({ kind: 'verify', place: 'remote_windows', condition: null, commands: [`& (Join-Path ${dir} 'partnerit-core.exe') --version`] })
  return steps.map((s, i) => ({ ...s, id: i + 1 }))
}

/** `core_install_plan` of a scenario: the question while no choice was made, else the steps. */
export function installPlan(scenario: string, probe: InstallProbe, args: { transport?: string; route?: string; install?: string; admin?: string }, n: number): InstallPlan {
  const rdp = args.transport === 'rdp'
  const sys = probe.ssh.system
  const uac = uacScenario(scenario)
  const base = {
    id: `i${n}`,
    probe: probe.id,
    transport: (rdp ? 'rdp' : 'ssh') as 'ssh' | 'rdp',
    version: INSTALL_VERSION,
    admin: null as string | null,
    chosen: null,
    instructions: null,
    root: null as InstallPlan['root'],
    register: rdp ? { host: probe.host, account: 'tester' } : probe.register,
    uac_prompt: (rdp ? (uac ? uacPrompt(scenario) : scenario === 'install-rdp-question' ? 'credentials' : 'consent') : null) as InstallPlan['uac_prompt'],
  }
  if (!rdp && scenario === 'install-instructions')
    return { ...base, state: 'instructions', question: null, install: null, installs: [], route: 'instructions', routes: [], steps: [], file: fileView(LINUX_FILE, 'deb', null), instructions: { reason: 'glibc_too_old', file: LINUX_FILE } }
  const installs: InstallKind[] = rdp ? (uac ? ['elevated_uac', 'user', 'elevated_login'] : ['user', 'elevated_login']) : probe.installs
  const rdpDefault: InstallKind | null = ['install-rdp-plan', 'install-rdp-done', 'install-rdp-run-start-failed'].includes(scenario) ? 'user' : scenario === 'install-rdp-consent' ? 'elevated_login' : null
  const install = (args.install as InstallKind | undefined) ?? (rdp ? rdpDefault : probe.install)
  const file = rdp ? fileView(WINDOWS_FILE, 'zip', null) : fileView(LINUX_FILE, 'deb', null)
  if (!install) {
    const admin = rdp ? 'no' : (probe.admin ?? 'no')
    return { ...base, state: 'question', question: { kind: 'elevation', admin, installs }, install: null, installs, route: 'instructions', routes: [], steps: [], file }
  }
  const online = !scenario.startsWith('install-file')
  const routes: InstallRoute[] = rdp
    ? [...(online ? (['window_download'] as InstallRoute[]) : []), 'window_file']
    : install === 'user'
      ? [...(sys?.internet ? (['release_download'] as InstallRoute[]) : []), ...(online ? (['window_download'] as InstallRoute[]) : []), 'window_file']
      : [...(sys?.internet ? (['repository', 'release_download'] as InstallRoute[]) : []), ...(online ? (['window_download'] as InstallRoute[]) : []), 'window_file']
  const wanted = args.route as InstallRoute | undefined
  const route = wanted && routes.includes(wanted) ? wanted : routes[0]
  const steps = rdp ? windowsSteps(install, route, probe.core.installed !== null) : linuxSteps(install, route, probe.core.installed !== null)
  const root: InstallPlan['root'] = rdp ? null : install === 'system' ? (sys?.privilege === 'root' ? 'root' : 'sudo') : install === 'elevated_sudo' ? 'sudo' : install === 'elevated_login' ? 'admin_login' : install === 'elevated_su' ? 'su' : null
  return { ...base, state: 'ready', question: null, install, installs, admin: install === 'elevated_login' ? (args.admin ?? 'Administrator') : null, route, routes, steps, file: { ...file, sha256: online ? FAKE_SHA : null }, root }
}

/** What a run says (the computer's own words, fake), by step kind. */
export const INSTALL_OUTPUT: Record<string, string[]> = {
  prerequisites: ['Hit:1 http://deb.debian.org/debian trixie InRelease', 'Reading package lists...', 'ca-certificates is already the newest version (20250419).', 'curl is already the newest version (8.14.1-2).'],
  repository: ['Selecting previously unselected package partnerit-release.', 'Unpacking partnerit-release (1) ...', 'Setting up partnerit-release (1) ...', 'Get:2 https://partnerit-pl.github.io/partnerit/apt stable InRelease [2,481 B]'],
  install: ['Reading package lists...', 'The following packages will be upgraded:', '  partnerit-core', `Get:1 https://partnerit-pl.github.io/partnerit/apt stable/main amd64 partnerit-core amd64 ${INSTALL_VERSION} [9,912 kB]`, `Unpacking partnerit-core (${INSTALL_VERSION}) over (0.2.2) ...`],
  stop_old_core: ['the core stopped'],
  verify: ['found /usr/bin/partnerit-core', 'expected /usr/bin/partnerit-core', 'same yes', `partnerit-core ${INSTALL_VERSION}`],
}

/** "Is this the same machine?" (`hostq=…`), about the session ssh-1; the known host is web01 of the Systems view. */
const fakeKey = (end: string) => ({ kind: 'ssh-host-key', algorithm: 'ED25519', value: `SHA256:${end}` })
const NEW_KEY = fakeKey('FAKEnewFAKEnewFAKEnewFAKEnewFAKEnewFAKEnew0')
const knownWeb = { host_id: WEB01, short_id: WEB01.slice(0, 8), name: 'web01.example.test', machine_name: 'web01.example.test', addresses: ['192.0.2.10', 'web01.example.test'], systems: ['Shop', 'Billing'], fingerprints: [fakeKey('KNOWNknownKNOWNknownKNOWNknownKNOWNknown000')] }
export const hostQuestions = [
  { protocol: 'ssh', session: 'ssh-1', target: 'demo-admin@192.0.2.21:22', kind: 'name_differs', reported: { machine_name: 'web02.example.test', address: '192.0.2.21', fingerprints: knownWeb.fingerprints }, candidates: [knownWeb] },
  { protocol: 'ssh', session: 'ssh-1', target: 'demo-admin@192.0.2.21:22', kind: 'key_changed', reported: { machine_name: 'web01.example.test', address: '192.0.2.10', fingerprints: [NEW_KEY] }, candidates: [knownWeb] },
  {
    protocol: 'ssh', session: 'ssh-1', target: 'demo-admin@192.0.2.21:22', kind: 'ambiguous', reported: { machine_name: null, address: '192.0.2.21', fingerprints: knownWeb.fingerprints },
    candidates: [knownWeb, { host_id: 'demo-host-clone', short_id: 'demo-hos', name: 'Shop web, second', machine_name: 'web01.example.test', addresses: ['192.0.2.11'], systems: [], fingerprints: knownWeb.fingerprints }],
  },
]
/** `hostq=two`: two sessions that show something of the same known host. */
export const hostQuestionsTwo = [hostQuestions[0]!, { ...hostQuestions[1]!, session: 'ssh-2' }]
/** `hostq=both_key|both_certificate|first_key`: the changed key of a host with an SSH key and an RDP certificate, its changed
 *  certificate, and the first key of a host known only by its certificate. */
const fakeCertificate = (end: string) => ({ kind: 'rdp-certificate', algorithm: 'x509', value: `SHA256:${end}` })
const KNOWN_CERTIFICATE = fakeCertificate('fakeknownCERTfakeknownCERTfakeknownCERTfake')
const changed = (protocol: string, shown: ReturnType<typeof fakeKey>, known: ReturnType<typeof fakeKey>[]) => ({
  protocol, session: 'ssh-1', target: 'demo-admin@192.0.2.10:22', kind: 'key_changed', reported: { machine_name: 'web01.example.test', address: '192.0.2.10', fingerprints: [shown] }, candidates: [{ ...knownWeb, fingerprints: known }],
})
export const hostQuestionsByKind: Record<string, ReturnType<typeof changed>> = {
  both_key: changed('ssh', NEW_KEY, [...knownWeb.fingerprints, KNOWN_CERTIFICATE]),
  both_certificate: changed('ssh', fakeCertificate('fakenewCERTfakenewCERTfakenewCERTfakenewCER'), [...knownWeb.fingerprints, KNOWN_CERTIFICATE]),
  first_key: changed('ssh', NEW_KEY, [KNOWN_CERTIFICATE]),
}

// unseen=1: texts of agents and machines with characters that are not seen or turn the direction of the text, and long
// ones: everything that stands beside a decision shows them as codes and keeps the window's own words in view.
if (typeof location !== 'undefined' && new URLSearchParams(location.search).get('unseen') === '1') {
  hold.command = 'cp /srv/demo-app/release\u202E/gpj.yad\u202C /srv/demo\u200B-app/\nsystemctl restart demo-app'
  hold.sections[0]!.title = 'cp /srv/demo-app/release\u202E/gpj.yad\u202C'
  hold.sections[0]!.items = ['/srv/demo\u200B-app/release']
  Object.assign(PLACE_RECORDS[144]!.data, { command: 'cat /srv/release\u202E/gpj.yad' })
  knownWeb.systems = ['Shop\u202E]gnilliB', 'Bil\u200Bling']
  webQuestions.ask!.message = `Please confirm the sign-in.\u202E ${'A long explanation of the agent. '.repeat(60)}`
}
