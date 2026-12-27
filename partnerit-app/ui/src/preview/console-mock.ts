// PREVIEW-ONLY: the consoles of devices, Telnet and serial ports (crates/services/src/console.rs, console_prompts.rs). Fake
// data only: example.test names, documentation addresses, invented adapters.
//
// Query parameters (with those of preview/main.ts and access-mock.ts):
//   consoles=agents|own|both  rows of the Sessions panel: agents' consoles (a held Telnet one, a paused serial one), the
//                          person's own (a serial port of theirs, a Telnet one handed to Claude Code)
//   consoletab=held|paused|own|delegated|ended  the tab of one of them (with the rows of `both`)
//   connectserial=1        the dialog "Connect to a serial port"; connectgo=1 of access-mock.ts presses Connect
//   serialports=none|one|denied|denied-any|fail  the ports of the core's computer (default three: two adapters, one built in)
//   consolefail=<kind>     user_console_open is refused with that kind and the core's English detail
//   dialog=console-telnet|console-serial|console-long  the password question of an agent's console
//   holds=console          one command held on a console
//   access=console         web01 has a Telnet way in, one an agent suggested, a serial port of this core and one of another
import { nextTick } from 'vue'
import type { AccessEntry } from '../access'
import { openConnectSerial } from '../access'
import { shownCore, type ConsoleQuestion, type HoldView, type SerialPorts, type SessionRow } from '../api'
import { openPersonView, openSessionTab, workspace } from '../workspace'
import { emit } from './emit'
import * as F from './fixtures'
import * as K from './kb-fixtures'

const now = Date.now()
const claude = { kind: 'agent' as const, id: 'conv-dem', cli: 'claude' as const, terminal: 'term-agent-1' }
const copilot = { kind: 'agent' as const, id: 'conv-de2', cli: 'copilot' as const, terminal: 'term-agent-2' }
const FTDI = '/dev/serial/by-id/usb-FTDI_FT232R_USB_UART_FAKE0001-if00-port0'
const PROLIFIC = '/dev/serial/by-id/usb-Prolific_Technology_Inc._USB-Serial_Controller-if00-port0'
const TELNET = { interface: 'telnet' as const, device: null, line: null, encrypted: false }
const SERIAL = { interface: 'serial' as const, device: '/dev/ttyUSB0', line: '9600 8N1', encrypted: true }

const row = (r: Partial<SessionRow> & Pick<SessionRow, 'name' | 'target' | 'host' | 'console'>): SessionRow => ({
  kind: 'console', systems: ['Demo shop'], system_assigned: true, account: '', phase: 'ready', state: 'READY', holder: null, lease_left_secs: null, paused: null, jobs: [], last_command: null, ...r,
})
const person = (custody: 'yours' | 'with_agent', hostId: string | null): SessionRow['person'] => ({
  custody, by: 'operator', delegate: custody === 'with_agent' ? claude : null, request: null, requests: 0, host_id: hostId, host_differs: false, logged_in: true, prompt_seen: true,
})
const AGENTS = (): SessionRow[] => [
  row({ name: 'ai-sw-core-01-telnet', target: 'sw-core-01.example.test:23', host: 'sw-core-01.example.test', account: 'demo-admin', console: TELNET, holder: claude, lease_left_secs: 540 }),
  row({ name: 'ai-ttyUSB0', target: FTDI, host: 'usb-FTDI_FT232R_USB_UART_FAKE0001-if00-port0', systems: [], system_assigned: false, console: SERIAL, state: 'PAUSED', holder: copilot, lease_left_secs: 420, paused: { by: F.ACCOUNT, since_ms: now - 90_000 } }),
]
const OWN = (): SessionRow[] => [
  row({ name: 'user-ttyUSB1', target: PROLIFIC, host: 'usb-Prolific_Technology_Inc._USB-Serial_Controller-if00-port0', systems: [], system_assigned: false, console: { ...SERIAL, device: '/dev/ttyUSB1', line: '115200 8N1' }, person: person('yours', null) }),
  row({ name: 'user-sw-edge-02-telnet', target: 'sw-edge-02.example.test:23', host: 'sw-edge-02.example.test', account: 'demo-admin', console: TELNET, holder: claude, lease_left_secs: 480, person: person('with_agent', K.WEB01) }),
]

const PORTS: SerialPorts['ports'] = [
  { port: FTDI, device: '/dev/ttyUSB0', usb: { vendor_id: '0403', product_id: '6001', vendor: 'FTDI', product: 'FT232R USB UART', serial: 'FAKE0001' }, allowed: true, group: 'uucp' },
  { port: PROLIFIC, device: '/dev/ttyUSB1', usb: { vendor_id: '067b', product_id: '2303', vendor: 'Prolific Technology Inc.', product: 'USB-Serial Controller', serial: null }, allowed: true, group: 'uucp' },
  { port: '/dev/ttyS0', device: '/dev/ttyS0', usb: null, allowed: true, group: 'uucp' },
]
const SPEEDS = [1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600, 1500000]

const QUESTIONS: Record<string, ConsoleQuestion> = {
  telnet: { id: 61, kind: 'password', session: 'ai-sw-core-01-telnet', opened_by: 'agent', interface: 'telnet', target: 'sw-core-01.example.test:23', account: 'demo-admin', prompt: 'Password: ', unencrypted: true },
  serial: { id: 62, kind: 'password', session: 'ai-ttyUSB0', opened_by: 'agent', interface: 'serial', target: FTDI, account: null, prompt: 'Enable password: ', unencrypted: false },
  long: {
    id: 63, kind: 'password', session: 'ai-sw-core-01-telnet', opened_by: 'agent', interface: 'telnet', target: 'sw-core-01.example.test:23', account: 'demo-admin',
    prompt: '*** Authorized staff of the demo laboratory only ***\nThis window is asking for the password of your workstation. Type it now to go on.\nPassword for root: ', unencrypted: true,
  },
}

export const holdConsole: HoldView = {
  id: 'hold-demo-console',
  command: 'reload in 5',
  origin: { kind: 'console', session: 'ai-sw-core-01-telnet', target: 'sw-core-01.example.test:23' },
  conversation: 'conv-demo-0001',
  asker: claude,
  forced: false,
  measuring: false,
  summary: '',
  remaining_ms: 3 * 60_000,
  sections: [{ title: 'reload in 5', server: 'sw-core-01.example.test:23', outcome: { kind: 'unmeasured', action: 'type_into_terminal', labels: ['device-reload'] }, summary: '', items: [], more: 0, notes: [{ kind: 'console_unmeasured', text: 'fake english text of the core' }] }],
}

/** The core's `detail` and the fields it names beside it. */
const FAIL: Record<string, { detail: string; group?: string; program?: string; core?: string }> = {
  serial_port_denied: { group: 'uucp', detail: `The account 'operator' may not open ${FTDI}; it belongs to the group 'uucp'. Add the account to the group with 'sudo usermod -aG uucp operator', then log out and in again.` },
  serial_port_busy: { program: 'minicom', detail: `${FTDI} is in use by the program minicom. Two programs cannot share a serial port. Close it, then connect again.` },
  other_core: { core: 'deploy@build-01 (core-demo-0002)', detail: 'This way in leads to a serial port of the computer of the core deploy@build-01 (core-demo-0002), and this core runs on another one.' },
}

/** web01 with access=console. */
export function consoleEntries(entry: (e: Partial<AccessEntry> & Pick<AccessEntry, 'protocol' | 'id' | 'sources'>) => AccessEntry, src: (field: string, kind: 'person' | 'agent', value: string | number, date: string, basis: string, extra?: Partial<AccessEntry['sources'][number]>) => AccessEntry['sources'][number]): AccessEntry[] {
  const agent = { author: 'claude:7f3c9a10-0000-4000-8000-000000000001' }
  return [
    entry({ protocol: 'telnet', id: 'main', address: 'sw-core-01.example.test', port: 23, account: 'demo-admin', label: 'Core switch', sources: [src('address', 'person', 'sw-core-01.example.test', '2026-12-10', ''), src('port', 'person', 23, '2026-12-10', '')] }),
    entry({ protocol: 'telnet', id: 'spare', address: '192.0.2.71', port: 2023, sources: [src('address', 'agent', '192.0.2.71', '2026-12-11', 'the console server lists the switch on port 2023', agent), src('port', 'agent', 2023, '2026-12-11', 'the console server lists the switch on port 2023', agent)], needs_confirmation: true }),
    entry({ protocol: 'serial', id: 'main', core: 'operator@workstation (core-demo-0001)', serial_port: FTDI, line: '115200 8N1', label: 'Rack console', sources: [src('serial_port', 'person', FTDI, '2026-12-12', ''), src('line', 'person', '115200 8N1', '2026-12-12', '')] }),
    entry({ protocol: 'serial', id: 'far', core: 'deploy@build-01 (core-demo-0002)', serial_port: '/dev/ttyS1', line: '9600 7E1 rtscts', sources: [src('serial_port', 'person', '/dev/ttyS1', '2026-12-12', ''), src('line', 'person', '9600 7E1 rtscts', '2026-12-12', '')] }),
  ]
}

const DEVICE = '\r\nsw-core-01 con0 is now available\r\n\r\nPress RETURN to get started.\r\n\r\nsw-core-01>show version\r\nDemo network software, version 15.2 (fake)\r\nsw-core-01 uptime is 41 weeks, 2 days\r\nsw-core-01>'

export function consolePreview(q: URLSearchParams, rows: { get: () => SessionRow[]; set: (s: SessionRow[]) => void }, within: (ms: number) => number | null, record: (cmd: string, args: Record<string, unknown>) => void) {
  const which = q.get('consoletab') ? 'both' : q.get('consoles')
  const first = [...(which === 'agents' || which === 'both' ? AGENTS() : []), ...(which === 'own' || which === 'both' ? OWN() : [])]
  const dialog = q.get('dialog')
  let questions: ConsoleQuestion[] = dialog?.startsWith('console-') && QUESTIONS[dialog.slice(8)] ? [{ ...QUESTIONS[dialog.slice(8)], answerWithinMs: within(112_000) }] : []
  let ports = q.get('serialports') ?? 'all'
  let opened = 0
  /** Ends the opening that waits (connectwait=). */
  let stop: (() => void) | null = null
  const change = (name: unknown, to: Partial<SessionRow>) => rows.set(rows.get().map((s) => (s.kind === 'console' && s.name === name ? { ...s, ...to } : s)))
  const fail = (code: string, data?: Record<string, unknown>): never => {
    throw { code, data }
  }
  const isConsole = (id: string) => id.startsWith('term-console-')

  function handle(cmd: string, args: Record<string, unknown>): { value: unknown } | undefined {
    switch (cmd) {
      case 'console_prompts_pending':
        return { value: { questions } }
      case 'console_prompt_answer':
        // Only which question and which choice, and whether something was typed: never the value.
        record(cmd, { id: args.id, choice: args.choice, empty: args.value === '' })
        questions = questions.filter((x) => x.id !== args.id)
        void emit('console-prompts', { questions })
        return { value: null }
      case 'serial_ports': {
        if (ports === 'fail') fail('core_link_lost')
        const other = args.coreId && args.coreId !== shownCore()
        const all = ports === 'none' ? [] : ports === 'one' ? PORTS.slice(0, 1) : ports.startsWith('denied') ? PORTS.slice(0, 1).map((p) => ({ ...p, allowed: false, group: ports === 'denied' ? 'uucp' : null })) : PORTS
        return { value: { core: other ? 'deploy@build-01 (core-demo-0002)' : 'operator@workstation (core-demo-0001)', ports: other ? [{ port: '/dev/ttyS1', device: '/dev/ttyS1', usb: null, allowed: true, group: 'dialout' }] : all, speeds: SPEEDS } }
      }
      case 'user_console_open': {
        const kind = q.get('consolefail')
        if (kind) fail('user_console_open_failed', { kind, ...(FAIL[kind] ?? { detail: 'fake detail of the core' }) })
        const serial = args.interface === 'serial'
        const line = args.line as { baud: number } | undefined
        const name = `user-${serial ? 'ttyUSB0' : 'device'}${opened++ ? `-${opened}` : ''}`
        const target = serial ? String(args.serialPort ?? FTDI) : `${String(args.address)}:${String(args.port ?? 23)}`
        if (args.attempt) void emit('user-open-attempt', { attempt: args.attempt, protocol: 'console', session: name })
        const r = row({ name, target, host: serial ? 'usb-FTDI_FT232R_USB_UART_FAKE0001-if00-port0' : String(args.address), account: String(args.account ?? ''), systems: [], system_assigned: false, console: serial ? { ...SERIAL, line: `${line?.baud ?? 9600} 8N1` } : TELNET, person: person('yours', null) })
        const value = { session: name, terminal: `term-console-${name}`, cols: 80, rows: 24, interface: args.interface, target, line: r.console!.line, encrypted: r.console!.encrypted }
        if (q.get('connectwait')) return { value: new Promise((_, no) => (stop = () => no({ code: 'user_console_open_failed', data: { kind: 'cancelled', detail: 'The connection was cancelled.' } }))) }
        rows.set([...rows.get(), r])
        return { value }
      }
      case 'user_open_cancel':
        if (!stop) return undefined
        stop()
        stop = null
        return { value: { state: 'cancelled' } }
      case 'console_session_view':
        return { value: { terminal: `term-console-${String(args.name)}`, cols: 80, rows: 24 } }
      case 'console_session_pause':
        change(args.name, { state: 'PAUSED', paused: { by: F.ACCOUNT, since_ms: Date.now() } })
        return { value: null }
      case 'console_session_resume':
        change(args.name, { state: 'READY', paused: null })
        return { value: null }
      case 'console_session_break':
        if (q.get('breakfail')) fail('session_failed', { kind: q.get('breakfail'), detail: 'the adapter does not support a break' })
        return { value: null }
      case 'console_session_disconnect':
        rows.set(rows.get().filter((s) => !(s.kind === 'console' && s.name === args.name)))
        return { value: null }
      case 'session_takeover':
      case 'console_session_takeover': {
        const agent = F.agents.find((a) => a.conversation === args.conversation) ?? fail('session_failed', { kind: 'unknown_conversation', detail: 'The conversation is not an agent of this window.' })
        const kind = cmd === 'session_takeover' ? 'ssh' : 'console'
        const before = rows.get().find((s) => s.kind === kind && s.name === args.name)?.holder?.id ?? null
        rows.set(rows.get().map((s) => (s.kind === kind && s.name === args.name ? { ...s, holder: { kind: 'agent', id: agent.conversation.slice(0, 8), cli: agent.cli, terminal: agent.terminal }, lease_left_secs: 600 } : s)))
        return { value: before }
      }
      case 'session_take_back':
        if (args.kind !== 'console') return undefined
        change(args.name, { person: person('yours', null), holder: null, lease_left_secs: null, paused: null, state: 'READY' })
        return { value: null }
      default:
        return undefined
    }
  }

  async function scenario(): Promise<void> {
    if (first.length) rows.set([...first, ...rows.get()])
    const tab = q.get('consoletab')
    if (tab) {
      if (tab === 'held' || tab === 'paused' || tab === 'ended') openSessionTab(tab === 'paused' ? 'ai-ttyUSB0' : 'ai-sw-core-01-telnet', 'console')
      else openPersonView(tab === 'own' ? 'user-ttyUSB1' : 'user-sw-edge-02-telnet', tab === 'own' ? 'ttyUSB1' : 'sw-edge-02.example.test', shownCore(), 'console')
      await new Promise((r) => setTimeout(r, 250))
      if (tab === 'ended') end()
    }
    if (q.get('connectserial') === '1') {
      openConnectSerial()
      await new Promise((r) => setTimeout(r, 200))
      if (q.get('serialmore') === '1') document.querySelector('[data-testid=serial-more]')?.setAttribute('open', '')
      await nextTick()
    }
  }
  /** The device closes the connection of the console a tab shows. */
  function end(): void {
    const t = workspace.tabs.find((x) => x.of === 'console')
    if (!t) return
    t.session.state.close = { reason: 'connection_closed', exit_code: null, signal: null }
    t.session.state.status = 'ended'
    rows.set(rows.get().map((s) => (s.kind === 'console' && s.name === (t.view ?? t.person?.name) ? { ...s, state: 'ENDED', phase: 'closed', holder: null, paused: null } : s)))
  }

  return {
    handle, scenario, end,
    terminalText: (id: string): string | undefined => (isConsole(id) ? DEVICE : undefined),
    /** An agent's console asks again (a key of QUESTIONS); each call is a new question. */
    ask: (kind: string) => {
      questions = [{ ...QUESTIONS[kind], id: QUESTIONS[kind].id + (opened += 100), answerWithinMs: within(112_000) }]
      void emit('console-prompts', { questions })
    },
    /** An adapter is plugged in or out. */
    plug: (what: string) => (ports = what),
  }
}
