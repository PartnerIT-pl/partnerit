// PREVIEW-ONLY: the PowerShell of the RDP sessions (rdp_powershell_view, _start, _run, _password and the event
// `rdp-powershell`), answered as crates/services/src/rdp_powershell.rs does it, with fake commands and outputs.
//
// `ps=<state>` is the state of the session ai-win-app01 (preview/main.ts); the other RDP session's PowerShell was never
// started. A command of the person runs for 400 ms ("Start-Sleep" in it: until PowerShell is started anew).
import { nextTick } from 'vue'
import { ACCOUNT } from './fixtures'
import type { PowerShellBy, PowerShellEntry, PowerShellPage, PowerShellView, SessionRow } from '../api'
import { openPowerShell, workspace } from '../workspace'
import { emit } from './emit'

const NAME = 'ai-win-app01'
const now = Date.now()
const AGENT: PowerShellBy = { kind: 'agent', agent: { kind: 'agent', id: 'conv-dem', cli: 'claude', terminal: 'term-agent-1' } as never }
const PERSON: PowerShellBy = { kind: 'person', name: ACCOUNT }

const SERVICES = `
Status   Name               DisplayName
------   ----               -----------
Running  W3SVC              World Wide Web Publishing Service
Stopped  DemoShopWorker     Demo Shop background worker
Running  WinRM              Windows Remote Management (WS-Management)
`
const EVENTS = Array.from({ length: 64 }, (_, i) => `2026-12-25 ${String(8 + Math.floor(i / 10)).padStart(2, '0')}:${String((i * 7) % 60).padStart(2, '0')}:12  Error  DemoShopWorker  7031  The service terminated unexpectedly (${i + 1} times).`).join('\r\n')

function entry(e: Partial<PowerShellEntry> & { command: string; at: number }): Omit<PowerShellEntry, 'number'> {
  const { at, ...rest } = e
  const at_ms = now - at * 1000
  return { job: `job-${Math.random().toString(36).slice(2, 10)}`, by: AGENT, tool: null, label: null, kind: 'command', command_cut: false, state: 'done', ran: true, at_ms, started_ms: at_ms, ended_ms: at_ms + 1400, exit_code: 0, output: '', output_cut_from: null, ...rest }
}

export function powershellPreview(q: URLSearchParams, sessions: () => SessionRow[], show: (rows: SessionRow[]) => void) {
  const state = q.get('ps')
  const old = q.get('corecaps') === 'old'
  const entries: (PowerShellEntry & { revision: number })[] = []
  let revision = 0
  const add = (e: Omit<PowerShellEntry, 'number'>) => {
    entries.push({ ...e, number: entries.length + 1, revision: ++revision })
    return entries[entries.length - 1]
  }
  if (state !== 'empty' && state !== 'not_started') {
    add(entry({ at: 900, command: 'Get-ComputerInfo | Select-Object OsName, OsVersion, CsDomain', tool: 'registry_collect', label: 'windows_inventory', output: '\r\nOsName    : Microsoft Windows Server 2022 Standard\r\nOsVersion : 10.0.20348\r\nCsDomain  : example.test\r\n' }))
    add(entry({ at: 600, command: "Get-Service W3SVC, DemoShopWorker, WinRM", output: SERVICES }))
    add(entry({ at: 540, command: "Get-WinEvent -FilterHashtable @{\n  LogName = 'System'\n  ProviderName = 'Service Control Manager'\n  Level = 2\n} | Format-Table TimeCreated, LevelDisplayName, Id, Message", output: EVENTS, output_cut_from: 2_411_724 }))
    add(entry({ at: 480, command: 'Start-Service DemoShopWorker', exit_code: 1, output: "Start-Service : Service 'Demo Shop background worker (DemoShopWorker)' cannot be started.\r\n    + CategoryInfo : OpenError" }))
    add(entry({ at: 300, by: PERSON, kind: 'password', command: '$db', output: null }))
    add(entry({ at: 280, by: PERSON, command: 'Invoke-Command -ComputerName db-01 -Credential $db { hostname }', output: 'DB-01\u202egpj.exe\r\n' }))
    add(entry({ at: 200, by: PERSON, command: 'Set-Location C:\\DemoShop' }))
  }
  const ps: PowerShellView = { state: 'not_started', since_ms: now - 30_000, reason: null, busy: null }
  const busyWith = (e: PowerShellEntry | null) => {
    ps.state = e ? 'busy' : 'idle'
    ps.since_ms = Date.now()
    ps.busy = e ? { job: e.job, since_ms: e.started_ms ?? Date.now(), by: e.by, tool: e.tool, label: e.label, command: e.command } : null
  }
  if (!state || state === 'busy') {
    busyWith(add(entry({ at: 95, command: 'Get-ChildItem C:\\DemoShop\\logs -Recurse | Select-String -Pattern "timeout" | Group-Object Path', state: 'running', ended_ms: null, exit_code: null, output: null })))
    if (state) add(entry({ at: 20, by: PERSON, command: 'Get-Date', state: 'waiting', ran: false, started_ms: null, ended_ms: null, exit_code: null, output: null }))
  } else if (state === 'no_drive') Object.assign(ps, { state: 'not_started', reason: 'no_drive' })
  else if (state === 'not_entered') Object.assign(ps, { state: 'not_started', reason: 'not_entered' })
  else if (state === 'ended') Object.assign(ps, { state: 'ended', reason: 'closed' })
  else if (state === 'starting' || state === 'not_answering' || state === 'not_started') ps.state = state
  else ps.state = 'idle'

  const rows = (list: SessionRow[]): SessionRow[] =>
    list.map((s) => (s.kind !== 'rdp' || old ? s : { ...s, powershell: s.name === NAME ? { ...ps } : { state: 'not_started', since_ms: now, reason: null, busy: null } }))
  const changed = () => {
    show(rows(sessions()))
    void emit('rdp-powershell', { name: NAME, revision })
  }
  const change = (e: (typeof entries)[number], to: Partial<PowerShellEntry>) => Object.assign(e, to, { revision: ++revision })
  const refuse = (kind: string, detail = 'The preview refuses it.'): never => {
    throw { code: 'session_failed', data: { kind, detail } }
  }
  const refusal = q.get('psrefuse')

  function next(): void {
    const e = entries.find((x) => x.state === 'waiting')
    if (!e || ps.state !== 'idle') return
    change(e, { state: 'running', ran: true, started_ms: Date.now() })
    busyWith(e)
    changed()
    if (e.command.includes('Start-Sleep')) return
    setTimeout(() => {
      if (e.state !== 'running') return
      const wrong = e.command.startsWith('throw')
      change(e, { state: 'done', ended_ms: Date.now(), exit_code: wrong ? 1 : 0, output: wrong ? 'fake failure' : `output of ${e.command.split('\n')[0]}\r\n` })
      busyWith(null)
      changed()
      next()
    }, 400)
  }

  async function answer(cmd: string, args: Record<string, unknown>): Promise<unknown> {
    if (old) throw { code: 'unknown_command', data: {} }
    if (args.name !== NAME) return { powershell: { state: 'not_started', since_ms: now, reason: null, busy: null }, entries: [], next: 0, more: false, earlier: false } satisfies PowerShellPage
    if (cmd === 'rdp_powershell_view') {
      if (state === 'error') return refuse('no_session')
      const after = args.after as number | undefined
      const limit = Math.min(Number(args.limit ?? 50), Number(q.get('pslimit') || Infinity))
      const all = after === undefined ? entries : entries.filter((e) => e.revision > after).sort((a, b) => a.revision - b.revision)
      const page = after === undefined ? all.slice(-limit) : all.slice(0, limit)
      const bare = page.map(({ revision: _, ...e }) => ({ ...e }))
      return { powershell: { ...ps }, entries: bare, next: after === undefined || page.length === all.length ? revision : page[page.length - 1].revision, more: after !== undefined && page.length < all.length, earlier: after === undefined && page.length < all.length } satisfies PowerShellPage
    }
    if (!sessions().find((s) => s.kind === 'rdp' && s.name === NAME)?.paused) return refuse('not_paused')
    if (refusal) return refuse(refusal, q.get('psdetail') ?? undefined)
    if (cmd === 'rdp_powershell_start') {
      ps.state = 'starting'
      changed()
      await new Promise((done) => setTimeout(done, 500))
      for (const e of entries) if (e.state === 'running') change(e, { state: 'unknown' })
      busyWith(null)
      changed()
      setTimeout(next)
      return null
    }
    if (cmd === 'rdp_powershell_run') {
      const e = add(entry({ at: 0, by: PERSON, command: String(args.command), state: 'waiting', ran: false, at_ms: Date.now(), started_ms: null, ended_ms: null, exit_code: null, output: null }))
      changed()
      setTimeout(next, 50)
      return { job: e.job }
    }
    if (args.variable === 'args') return refuse('bad_variable')
    add(entry({ at: 0, by: PERSON, kind: 'password', command: `$${String(args.variable)}`, at_ms: Date.now(), output: null }))
    changed()
    return null
  }

  return {
    rows,
    handle: (cmd: string, args: Record<string, unknown>) => (cmd.startsWith('rdp_powershell_') ? { value: answer(cmd, args) } : null),
    /** Another session of the same name, in which an agent ran `n` commands; the core counts from the start again. */
    another(n: number): void {
      entries.length = 0
      revision = 0
      for (let i = 1; i <= n; i++) add(entry({ at: 0, command: `Get-Another ${i}`, output: 'new session\r\n' }))
    },
    /** An agent's command that ends at once, for the check of the list's place. */
    agentRuns(command: string): void {
      add(entry({ at: 0, command, at_ms: Date.now(), started_ms: Date.now(), ended_ms: Date.now() + 100, output: 'one\r\ntwo\r\n' }))
      changed()
    },
    async scenario(): Promise<void> {
      if (!state) return
      openPowerShell(NAME, workspace.desktops[0]?.desktop.core ?? null)
      const press = async (id: string) => {
        for (let i = 0; i < 40; i++) {
          await nextTick()
          const el = document.querySelector<HTMLElement>(`[data-testid=${id}]`)
          if (el) return el.click()
          await new Promise((done) => setTimeout(done, 50))
        }
      }
      const what = q.get('psdo')
      if (what === 'start') await press('powershell-new')
      if (what === 'open') await press('powershell-start-open')
      if (what === 'password') await press('powershell-password-open')
    },
  }
}
