// The ways into a host (design `direct-connect.md` sections 3 and 5, job-w646.7 and job-w646.10): the access entries the
// knowledge base keeps for each host of the registry (SSH, RDP, VNC and web administration panels on any port), the
// check of one entry, and the probe of the default ports (22, 3389, 5900). The commands are the core's
// (crates/services/src/access.rs, access_probe.rs: their top comments are the contract); this module adds nothing to
// it. Host ids belong to the core whose registry lists the host, so every command here goes to that core, the active
// one (the Systems view shows its registry), whichever core a connection then goes through.
//
// The automatic probe (owner's decision 9, 2026-12-15): when the window shows a host's ways in and the core says
// `probe: "pending"`, it asks once for `access_probe_defaults {auto: true}`; the core probes a host once per core and
// answers `skipped` otherwise. What it finds is only a suggestion: it becomes an entry when the person adds it.
//
// Check and the probe of the default ports may run through another core than the one that lists the host (job-w646.15
// and .18: the person chooses it in the ways-in list and in the connection dialog); a check through another core is
// shown with the entry and not stored, so the next reading of the list drops it (`unstored`).
//
// The core the person chose last for a host is a window setting (section 5, job-w646.14): the window keeps it in its
// settings file, keyed by host id (commands `connect_core_get` and `connect_core_set`, src-tauri/src/app_state.rs).
import { invoke } from '@tauri-apps/api/core'
import { reactive } from 'vue'
import { asApiError, shownCore, type ApiError, type CoreRow } from './api'
import { cores } from './cores'
import type { SignInWay } from './entra-rules'
import { hostRow, isHost, kb } from './kb'
import type { HostRow } from './kb-api'
import { merges } from './host-merge'
import { hostName } from './registry'
import type { SerialDraft } from './serial-line'
import type { WayDraft } from './web-ways'

export type Protocol = 'ssh' | 'rdp' | 'vnc' | 'web' | 'telnet' | 'serial'
export const PROTOCOLS: readonly Protocol[] = ['ssh', 'rdp', 'vnc', 'web', 'telnet', 'serial']
/** The protocols of a device's console: a terminal of the core over Telnet or a serial port (crates/services/src/console.rs). */
export const isConsole = (p: string): p is 'telnet' | 'serial' => p === 'telnet' || p === 'serial'
/** The protocols the default-port probe knows (no web panel is ever searched for). */
export const PROBED: readonly Protocol[] = ['ssh', 'rdp', 'vnc']
export const DEFAULT_PORT: Record<Exclude<Protocol, 'web' | 'serial'>, number> = { ssh: 22, rdp: 3389, vnc: 5900, telnet: 23 }

export type SourceKind = 'person' | 'configuration' | 'connection' | 'agent'
export type FactValue = boolean | number | string | string[]

export interface AccessSource {
  field: string
  kind: SourceKind
  value: FactValue
  date: string
  basis: string
  confidence: 'read' | 'to_confirm' | null
  fact_id: string
  author?: string
  gone_at?: string
  /** The fact came from another core. Absent when it did not. */
  elsewhere?: boolean
  /** A session an agent opened left this value of a connection. Absent when it did not. */
  by_agent?: boolean
}

export interface AccessDiffers {
  field: string
  value: FactValue
  kind: SourceKind
  date: string
  basis: string
}

/** The result of the last check of an entry from this core, while its target is unchanged. */
export interface LastCheck {
  status: 'answers' | 'other' | 'no_answer'
  /** The greeting in a few words ("SSH-2.0-OpenSSH_9.2", "HTTP 200, title: Cockpit"), or why nothing answered. */
  detail: string
  date: string
  target: string
  /** `<account>@<computer> (<instance>)`. */
  core: string
}

export interface AccessEntry {
  protocol: Protocol | string
  id: string
  address: string | null
  port: number | null
  display: number | null
  url: string | null
  product: string | null
  label: string | null
  account: string | null
  domain: string | null
  via: string | null
  /** A web panel inside a cluster or a cloud account (on its record, job-kps7 to job-jh8v): what the core forwards to,
   *  `<namespace>/service/<name>:<port>`, `<instance>[/<host>]:<port>`, `<zone>/<instance>:<port>` or
   *  `<bastion group>/<bastion>/<VM group>/<VM>:<port>` (web-ways.ts `wayOfEntry`). Absent when there is none. */
  kubernetes?: string | null
  aws_ssm?: string | null
  gcp_iap?: string | null
  azure_bastion?: string | null
  /** A serial port: the core whose computer has it (`<account>@<computer> (<instance>)`), the port by its stable name and the
   *  settings of the line (`9600 8N1`, serial-line.ts). Absent when there is none. */
  core?: string | null
  serial_port?: string | null
  line?: string | null
  /** Serial: whether the computer says "ready" when the port opens; absent or null means on. */
  ready_lines?: boolean | null
  reached_from: string[]
  last_used: string | null
  retired: boolean
  sources: AccessSource[]
  winner: SourceKind | null
  conflict: boolean
  differs: AccessDiffers[]
  /** `gone`: a later collection no longer finds it in the host's configuration. */
  outdated: { reason: string; since: string } | null
  needs_confirmation: boolean
  updated: string
  last_check?: LastCheck | null
}

export interface HostFingerprint {
  kind: string
  algorithm: string
  value: string
}

export interface HostAccess {
  host_id: string
  entries: AccessEntry[]
  fingerprints: HostFingerprint[]
  probe?: 'pending' | 'done'
  probed_at?: string | null
}

export interface ProbeSuggestion {
  protocol: Protocol
  address: string
  port: number
  id: string
  detail: string
  /** The arguments of `kb_access_set`, ready to send. */
  set: Record<string, unknown>
}

export interface Probed {
  host_id: string
  core: string
  auto: boolean
  skipped: boolean
  probe: 'pending' | 'done'
  probed_at: string | null
  results: { address: string; port: number; protocol: Protocol; status: string; detail: string }[]
  suggestions: ProbeSuggestion[]
  /** What the probe came to (job-w646.19): `found`, `known_only` (ports answered, all already listed), `unresolved`
   *  (no name resolved from the core), `no_address`, `nothing_answered`, or `skipped`. */
  outcome: ProbeOutcome
}

export type ProbeOutcome = 'found' | 'known_only' | 'unresolved' | 'no_address' | 'nothing_answered' | 'skipped'

export interface Checked {
  host_id: string
  protocol: string
  entry: string
  target: string | null
  checked: boolean
  last_check: LastCheck | null
}

/** What an entry says about where to connect, for a check from another core. */
export interface CheckTarget {
  protocol: string
  address?: string
  port?: number
  display?: number
  url?: string
  serialPort?: string
  viaTunnel?: boolean
}

export interface CheckedTarget {
  protocol: string
  target: string | null
  checked: boolean
  last_check: LastCheck | null
}

export interface ProbedTarget {
  /** The label of the core that probed. */
  core: string
  results: Probed['results']
}

/** The fields of an entry the person writes (`kb_access_set`); absent fields are left as they are and null empties one (the core refuses what an
 *  entry needs). */
export interface EntryFields {
  address?: string | null
  port?: number | null
  display?: number | null
  url?: string
  product?: string | null
  label?: string | null
  account?: string | null
  domain?: string | null
  via?: string | null
  /** The tunnel of a web entry, at most one of the five; the text is `argsTunnel(args).remote` (web-ways.ts), for `via` the
   *  SSH end. `via` goes with a host, the others with the record they lead into (`hostId` is its `record_id`). */
  kubernetes?: string | null
  awsSsm?: string | null
  gcpIap?: string | null
  azureBastion?: string | null
  /** A serial port, the core whose computer has it (its label from `serial_ports`), and the settings of the line. */
  core?: string
  serialPort?: string
  line?: string
  /** Serial: sent when the person turned the lines off, or on again. */
  readyLines?: boolean
}

const on = (core: string | null) => (core ? { coreId: core } : {})

export const accessApi = {
  hostAccess: (hostId: string, includeRetired: boolean, core: string | null) => invoke<HostAccess>('host_access', { hostId, includeRetired, ...on(core) }),
  set: (hostId: string, protocol: string, id: string | null, fields: EntryFields, core: string | null) =>
    invoke<AccessEntry>('kb_access_set', { hostId, protocol, ...(id ? { id } : {}), ...fields, ...on(core) }),
  setRaw: (set: Record<string, unknown>, core: string | null) => invoke<AccessEntry>('kb_access_set', { ...set, ...on(core) }),
  confirm: (hostId: string, protocol: string, id: string, factIds: string[], core: string | null) =>
    invoke<AccessEntry>('kb_access_confirm', { hostId, protocol, id, factIds, ...on(core) }),
  retire: (hostId: string, protocol: string, id: string, core: string | null) => invoke<AccessEntry>('kb_access_retire', { hostId, protocol, id, ...on(core) }),
  /** A retired entry, for good. */
  remove: (hostId: string, protocol: string, id: string, core: string | null) =>
    invoke<{ host_id: string; protocol: string; id: string; facts: number }>('kb_access_delete', { hostId, protocol, id, ...on(core) }),
  check: (hostId: string, protocol: string, id: string, core: string | null) => invoke<Checked>('access_check', { hostId, protocol, id, ...on(core) }),
  probe: (hostId: string, protocols: Protocol[] | null, auto: boolean, core: string | null) =>
    invoke<Probed>('access_probe_defaults', { hostId, ...(protocols ? { protocols } : {}), ...(auto ? { auto: true } : {}), ...on(core) }),
  // Through another core than the one that lists the host (job-w646.15): host ids belong to one core's registry, so
  // the other core is sent the address and never the id (crates/services/src/access_probe.rs, "Through another core").
  checkTarget: (target: CheckTarget, core: string | null) => invoke<CheckedTarget>('access_check_target', { ...target, ...on(core) }),
  probeTarget: (addresses: string[], protocols: Protocol[] | null, core: string | null) =>
    invoke<ProbedTarget>('access_probe_target', { addresses, ...(protocols ? { protocols } : {}), ...on(core) }),
  probeSuggest: (hostId: string, results: ProbedTarget['results'], fromCore: string, core: string | null) =>
    invoke<Probed>('access_probe_suggest', { hostId, core: fromCore, results, ...on(core) }),
}

/** What the page holds about the ways into one host of one core. */
export interface HostWays {
  loading: boolean
  data: HostAccess | null
  problem: ApiError | null
  includeRetired: boolean
  /** The probe of the default ports runs now (automatic or asked for). */
  probing: boolean
  probeProblem: ApiError | null
  /** What the last probe found and the person has neither added nor put aside. */
  suggestions: ProbeSuggestion[]
  /** The last probe found nothing to add (said once under the list). */
  probedNothing: boolean
  /** Why it found nothing: what the probe came to; `null` before a probe. */
  probeOutcome: ProbeOutcome | null
  /** Entries being checked now, by `<protocol>:<id>`. */
  checking: string[]
  /** Entries whose shown `last_check` came from another core (job-w646.18): shown, not stored, so it goes with the
   *  next reading of the list. By `<protocol>:<id>`. */
  unstored: string[]
}

/** By `<core>\u0000<hostId>`. */
const store = reactive(new Map<string, HostWays>())
/** The automatic probe was asked once in this login for these hosts (the core keeps the real once-per-core state). */
const autoAsked = new Set<string>()

const keyOf = (hostId: string, core: string | null) => `${core ?? ''}\u0000${hostId}`

export function waysOf(hostId: string, core: string | null = shownCore()): HostWays {
  const key = keyOf(hostId, core)
  let w = store.get(key)
  if (!w) {
    store.set(key, { loading: false, data: null, problem: null, includeRetired: false, probing: false, probeProblem: null, suggestions: [], probedNothing: false, probeOutcome: null, checking: [], unstored: [] })
    w = store.get(key)!
  }
  return w
}

/** Reads a host's ways in again; when the core has not probed its default ports yet, asks for that once. */
export async function loadWays(hostId: string, core: string | null = shownCore()): Promise<void> {
  const w = waysOf(hostId, core)
  w.loading = true
  try {
    w.data = await accessApi.hostAccess(hostId, w.includeRetired, core)
    w.problem = null
    // What the core sent is what it stored: a check from another core shown before is gone with this reading.
    w.unstored = []
  } catch (e) {
    w.problem = asApiError(e)
  } finally {
    w.loading = false
  }
  const key = keyOf(hostId, core)
  if (w.data?.probe === 'pending' && !autoAsked.has(key)) {
    autoAsked.add(key)
    void probeDefaults(hostId, null, true, core)
  }
}

/** The probe of the default ports, from the core; its findings wait as suggestions. */
export async function probeDefaults(hostId: string, protocols: Protocol[] | null, auto: boolean, core: string | null = shownCore(), via: string | null = null): Promise<Probed | null> {
  const w = waysOf(hostId, core)
  w.probing = true
  w.probeProblem = null
  w.probedNothing = false
  w.probeOutcome = null
  try {
    const r = await probeVia(hostId, protocols, auto, core, via)
    if (r.skipped) return r
    w.suggestions = r.suggestions
    w.probedNothing = !r.suggestions.length
    w.probeOutcome = r.outcome
    if (w.data) {
      w.data.probe = r.probe
      w.data.probed_at = r.probed_at
    }
    return r
  } catch (e) {
    // An automatic probe that fails says nothing: the button is there for a check the person asks for.
    if (!auto) w.probeProblem = asApiError(e)
    return null
  } finally {
    w.probing = false
  }
}

/** The probe from the core `via` when that is another core than `core`, which lists the host: `via` probes the
 *  addresses of the host, and `core` makes the suggestions of the findings. */
async function probeVia(hostId: string, protocols: Protocol[] | null, auto: boolean, core: string | null, via: string | null): Promise<Probed> {
  if (!via || via === core) return accessApi.probe(hostId, protocols, auto, core)
  const addresses = (hostRow(hostId)?.addresses ?? []).map((a) => hostPart(a)).filter((a): a is string => !!a)
  const found = await accessApi.probeTarget(addresses, protocols, via)
  return accessApi.probeSuggest(hostId, found.results, found.core, core)
}

/** The person adds a suggestion of the probe as an entry of their own. */
export async function addSuggestion(hostId: string, s: ProbeSuggestion, core: string | null = shownCore()): Promise<AccessEntry> {
  const entry = await accessApi.setRaw(s.set, core)
  const w = waysOf(hostId, core)
  w.suggestions = w.suggestions.filter((x) => x !== s)
  await loadWays(hostId, core)
  return entry
}

export function dropSuggestion(hostId: string, s: ProbeSuggestion, core: string | null = shownCore()): void {
  const w = waysOf(hostId, core)
  w.suggestions = w.suggestions.filter((x) => x !== s)
}

/** Checks one entry; the result comes back as the entry's `last_check`. */
export async function checkEntry(hostId: string, e: AccessEntry, core: string | null = shownCore(), via: string | null = null): Promise<Checked> {
  const w = waysOf(hostId, core)
  const k = `${e.protocol}:${e.id}`
  w.checking = [...w.checking, k]
  try {
    const r = await checkVia(hostId, e, core, via)
    const shown = w.data?.entries.find((x) => x.protocol === e.protocol && x.id === e.id)
    if (shown) shown.last_check = r.last_check
    const elsewhere = Boolean(via && via !== core)
    w.unstored = [...w.unstored.filter((x) => x !== k), ...(elsewhere && r.last_check ? [k] : [])]
    return r
  } finally {
    w.checking = w.checking.filter((x) => x !== k)
  }
}

/** The check from the core `via` when that is another core than `core`, which lists the host: `via` is sent what the
 *  entry says (its address, or the host's last one) and not the host's id; the result is not stored, only shown. */
async function checkVia(hostId: string, e: AccessEntry, core: string | null, via: string | null): Promise<Checked> {
  if (!via || via === core) return accessApi.check(hostId, e.protocol, e.id, core)
  const address = e.address ?? hostRow(hostId)?.address ?? undefined
  const r = await accessApi.checkTarget(
    {
      protocol: e.protocol,
      ...(address ? { address: hostPart(address) ?? address } : {}),
      ...(e.port !== null ? { port: e.port } : {}),
      ...(e.display !== null ? { display: e.display } : {}),
      ...(e.url ? { url: e.url } : {}),
      ...(e.serial_port ? { serialPort: e.serial_port } : {}),
      viaTunnel: [e.via, e.kubernetes, e.aws_ssm, e.gcp_iap, e.azure_bastion].some((w) => w != null),
    },
    via,
  )
  return { host_id: hostId, protocol: e.protocol, entry: e.id, target: r.target, checked: r.checked, last_check: r.last_check }
}

export const isChecking = (w: HostWays, e: AccessEntry) => w.checking.includes(`${e.protocol}:${e.id}`)
/** The entry's shown check came from another core and is not stored. */
export const isUnstored = (w: HostWays, e: AccessEntry) => w.unstored.includes(`${e.protocol}:${e.id}`)

/** The cores a check or a probe can run through: those linked now, and the one whose registry is shown. */
export function checkCores(shown: string | null): CoreRow[] {
  return (cores.view?.cores ?? []).filter((c) => c.link?.state === 'linked' || c.id === shown)
}

/** The current (not retired) entries of a protocol. */
export const entriesOf = (w: HostWays, p: string) => (w.data?.entries ?? []).filter((e) => e.protocol === p)

/** The protocols of the default-port probe that have no current entry. */
export function missingProbed(w: HostWays): Protocol[] {
  const have = new Set((w.data?.entries ?? []).filter((e) => !e.retired).map((e) => e.protocol))
  return PROBED.filter((p) => !have.has(p))
}

/** The source of the entry's identifying field, whose kind the entry shows ("yours", "in the configuration"). */
export function winnerSource(e: AccessEntry): AccessSource | undefined {
  const field = e.protocol === 'web' ? 'url' : e.protocol === 'serial' ? 'serial_port' : e.port !== null ? 'port' : e.display !== null ? 'display' : 'address'
  return e.sources.find((s) => s.field === field && s.kind === e.winner) ?? e.sources[0]
}

/** The host part of an address the registry keeps with its port (`web01.example.test:22`, `[fd00::1]:22`). */
export function hostPart(address: string | null | undefined): string | null {
  if (!address) return null
  const a = address.trim()
  const v6 = a.match(/^\[([^\]]+)\](?::\d+)?$/)
  if (v6) return v6[1]
  const m = a.match(/^([^:]+):\d+$/)
  return m ? m[1] : a
}

/** `address:port`, with an IPv6 address in brackets. */
export const addressText = (address: string, port: number | null): string => {
  const shown = address.includes(':') && !address.startsWith('[') ? `[${address}]` : address
  return port === null ? shown : `${shown}:${port}`
}

/** Where the entry leads, as one line: `address:port`, the display, the URL, or the serial port with its line. */
export function targetText(e: AccessEntry, fallbackAddress: string | null): string {
  if (e.protocol === 'web') return e.url ?? ''
  if (e.protocol === 'serial') return [e.serial_port ?? '?', e.line].filter(Boolean).join(', ')
  const address = e.address ?? fallbackAddress ?? '?'
  const shown = address.includes(':') && !address.startsWith('[') ? `[${address}]` : address
  if (e.protocol === 'vnc' && e.display !== null && e.port === null) return `${shown}:${e.display + 5900} (:${e.display})`
  return e.port !== null ? `${shown}:${e.port}` : shown
}

// ---- the core a host is reached through (design section 5)

/** The core the person last connected to the host through (a window setting); none when there is none or the window cannot say. */
export async function rememberedCore(hostId: string): Promise<string | null> {
  try {
    return (await invoke<string | null>('connect_core_get', { hostId })) ?? null
  } catch {
    return null
  }
}

/** Keeps the core of the connection as the host's default next time. A failed write only means the default is chosen again. */
export async function rememberCore(hostId: string, core: string): Promise<void> {
  try {
    await invoke<void>('connect_core_set', { hostId, coreId: core })
  } catch {
    // The settings file could not be written: the default is chosen again next time.
  }
}

/** The login ended: nothing of the ways in stays in the page. */
export function resetAccess(): void {
  store.clear()
  autoAsked.clear()
  connectUi.connect = null
  connectUi.address = null
  connectUi.entry = null
  connectUi.ask = null
  connectUi.picker = false
}

/** An address the person typed to connect to, taken apart. */
export interface TypedAddress {
  /** A host name or an IP address, without brackets. */
  address: string
  port: number | null
  account: string | null
  /** The whole address when it is a web page's (`http://` or `https://`). */
  url: string | null
  /** What the text itself says about the protocol: a URL's scheme or a well-known port; null: the person chooses. */
  protocol: Protocol | null
}

/**
 * `web01.example.test`, `admin@10.0.5.7:2222`, `[2001:db8::5]:22`, `2001:db8::5`, `https://panel.example.test:8443/`;
 * also `ssh://`, `rdp://`, `vnc://` and `telnet://` before an address. Null when the text is no address (a space in it, a port out of
 * range, a name that starts with a hyphen): the core checks again.
 */
export function typedAddress(text: string): TypedAddress | null {
  let t = text.trim()
  if (!t || /\s/.test(t)) return null
  if (/^https?:\/\//i.test(t)) {
    try {
      const u = new URL(t)
      return u.hostname ? { address: u.hostname.replace(/^\[|\]$/g, ''), port: u.port ? Number(u.port) : null, account: null, url: t, protocol: 'web' } : null
    } catch {
      return null
    }
  }
  const scheme = t.match(/^(ssh|rdp|vnc|telnet):\/\//i)
  if (scheme) t = t.slice(scheme[0].length).replace(/\/$/, '')
  const at = t.lastIndexOf('@')
  const account = at > 0 ? t.slice(0, at) : null
  const rest = t.slice(at + 1)
  const m = rest.match(/^\[([0-9a-f:.]+)\](?::(\d+))?$/i) ?? rest.match(/^([0-9a-f]*:[0-9a-f:.]*:[0-9a-f:.]*)$/i) ?? rest.match(/^([a-z0-9_][a-z0-9_.-]*)(?::(\d+))?$/i)
  if (!m) return null
  const port = m[2] === undefined ? null : Number(m[2])
  if (port !== null && (port < 1 || port > 65535)) return null
  const known = port === 22 ? 'ssh' : port === 23 ? 'telnet' : port === 3389 ? 'rdp' : port !== null && port >= 5900 && port <= 5999 ? 'vnc' : null
  return { address: m[1], port, account, url: null, protocol: (scheme?.[1].toLowerCase() as Protocol | undefined) ?? known }
}

// ---- the dialogs of the ways in (mounted once, in the workspace: TerminalWorkspace.vue)

export const connectUi = reactive({
  /** The connection dialog: the host and, from a row of the ways in, the entry chosen (`<protocol>:<id>`). */
  connect: null as { hostId: string; entry: string | null; draft?: ConnectDraft; key: number } | null,
  /** The connection to an address no host of the list has (owner's decision of 2026-12-16, point 6): what was typed. */
  address: null as { typed: TypedAddress; draft?: ConnectDraft; key: number } | null,
  /** The access-entry dialog: a new entry (with a protocol chosen or not) or an existing one to edit. `back`: it was
   *  opened from the connection dialog, which opens again after it. */
  entry: null as { hostId: string; protocol: Protocol | null; edit: AccessEntry | null; back: boolean; key: number } | null,
  /** "Ask an agent to find it". */
  ask: null as { hostId: string; key: number } | null,
  /** The global picker "Connect to a host". */
  picker: false,
})
let dialogKey = 0

/** What the person typed into a Connect dialog, for the way back from an attempt on a tab. Never a password: the dialog
 *  does not ask for one. */
export interface ConnectDraft {
  account: string
  port: string
  domain: string
  core: string | null
  /** Only of the dialog for a typed address. */
  protocol?: Protocol
  /** How the web panel is reached (web-ways.ts); also of the dialog for a recorded host. */
  web?: WayDraft
  address?: string
  via?: string
  url?: string
  /** The serial port and its line; also of the dialog for a recorded host. */
  serial?: SerialDraft
  /** How to sign in to a remote desktop (rdp-sign-in.ts); also of the dialog for a recorded host. */
  signIn?: SignInWay
  device?: string
}

export function openConnect(hostId: string, entry: string | null = null, draft?: ConnectDraft): void {
  connectUi.connect = { hostId: merges.follow(hostId), entry, draft, key: ++dialogKey }
}
export function openConnectAddress(typed: TypedAddress, draft?: ConnectDraft): void {
  connectUi.address = { typed, draft, key: ++dialogKey }
}
/** The same dialog for a serial port, which has no address to type. */
export const openConnectSerial = (): void => openConnectAddress({ address: '', port: null, account: null, url: null, protocol: 'serial' })

/** Every host of the shown registry once (a host in several systems is listed once). A cluster or a cloud account has no
 *  session to open. */
export function allHosts(): HostRow[] {
  const seen = new Map<string, HostRow>()
  for (const s of kb.systems) for (const h of s.hosts) if (isHost(h)) seen.set(h.host_id, h)
  for (const h of kb.unassigned) if (isHost(h)) seen.set(h.host_id, h)
  return [...seen.values()].sort((a, b) => hostName(a).localeCompare(hostName(b)))
}

/** The recorded host that has this address (or this name), whatever the port. One that waits for the person is not known to be the
 *  host's (waiting-addresses.ts), as in the core. */
export function hostAt(address: string): HostRow | undefined {
  const a = address.toLowerCase()
  return allHosts().find((h) => hostName(h).toLowerCase() === a || [h.address, ...h.addresses.filter((x) => !h.waiting_addresses?.includes(x))].some((x) => hostPart(x)?.toLowerCase() === a))
}
export function openEntryDialog(hostId: string, protocol: Protocol | null, edit: AccessEntry | null = null, back = false): void {
  connectUi.entry = { hostId: merges.follow(hostId), protocol, edit, back, key: ++dialogKey }
}
export function openAskAgent(hostId: string): void {
  connectUi.ask = { hostId: merges.follow(hostId), key: ++dialogKey }
}

/** The record `from` was merged into `to`: an open dialog goes on with the kept host, whose ways in are read again. What the
 *  person typed stays, because the dialog itself stays. */
export function followWays(from: string, to: string): void {
  let open = false
  for (const d of [connectUi.connect, connectUi.entry, connectUi.ask]) {
    if (d?.hostId !== from) continue
    d.hostId = to
    open = true
  }
  store.delete(keyOf(from, shownCore()))
  if (open || store.has(keyOf(to, shownCore()))) void loadWays(to)
}

/**
 * Ctrl+Shift+O (keyboard.ts): on a host's row of the Systems view, or with a host shown there, the connection dialog of
 * that host; anywhere else the picker "Connect to a host".
 */
export function connectFromHere(): void {
  const row = (document.activeElement as HTMLElement | null)?.closest<HTMLElement>('[data-testid="kb-host"]:not([data-kind]),[data-testid="kb-unassigned-host"]:not([data-kind])')
  if (row?.dataset.id) return openConnect(row.dataset.id)
  const shown = document.querySelector<HTMLElement>('[data-testid="kb-detail"][data-kind="host"]')
  if (shown?.dataset.id && shown.getClientRects().length) return openConnect(shown.dataset.id)
  connectUi.picker = true
}
