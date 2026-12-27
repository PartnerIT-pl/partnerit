// How a web panel is reached (job-2ona, on the logic of job-vygv, job-kps7, job-m9st, job-3ie8 and job-jh8v): directly, or
// through a tunnel the core opens and supervises: an SSH host (`via`), a Kubernetes service or pod (`kubectl
// port-forward`), AWS Session Manager, Google Cloud IAP or Azure Bastion. This module holds the window's side of the
// contract of `user_web_open` (crates/services/src/web_person.rs, its top comment): the form's draft, the arguments it
// becomes, what a recorded web entry already says, the session row's tunnel, and the words of each failure.
//
// Credentials never pass here: a tunnel names a host, a context, a profile, a project or a subscription, and the core
// uses what is already on its computer. A login that has expired is the person's to renew, in their own terminal.
import type { AccessEntry } from './access'
import type { ApiError, SessionRow, WebTunnelState } from './api'
import type { WebOpen } from './person-sessions'

export type WebWay = 'direct' | 'ssh' | 'kubernetes' | 'aws_ssm' | 'gcp_iap' | 'azure_bastion'
/** The ways in the order the form offers them: the common case first. */
export const WEB_WAYS: readonly WebWay[] = ['direct', 'ssh', 'kubernetes', 'aws_ssm', 'gcp_iap', 'azure_bastion']
export type TunnelKind = Exclude<WebWay, 'direct'>

/** The form's values, all as typed. */
export interface WayDraft {
  way: WebWay
  /** ssh: `account@host[:port]`, and the panel's `host[:port]` as the SSH host sees it. */
  via: string
  viaTo: string
  /** kubernetes */
  context: string
  namespace: string
  object: 'service' | 'pod'
  name: string
  /** aws_ssm */
  profile: string
  instanceId: string
  remoteHost: string
  /** gcp_iap */
  project: string
  zone: string
  instance: string
  /** azure_bastion */
  subscription: string
  bastionGroup: string
  bastion: string
  vmGroup: string
  vm: string
  /** The panel's port behind the tunnel (not for ssh: there it is part of `viaTo`). */
  port: string
}
export type WayField = Exclude<keyof WayDraft, 'way' | 'object'>

export const emptyWay = (way: WebWay = 'direct'): WayDraft => ({
  way,
  via: '',
  viaTo: '',
  context: '',
  namespace: '',
  object: 'service',
  name: '',
  profile: '',
  instanceId: '',
  remoteHost: '',
  project: '',
  zone: '',
  instance: '',
  subscription: '',
  bastionGroup: '',
  bastion: '',
  vmGroup: '',
  vm: '',
  port: '',
})

/** `<path>:<port>` split at its last colon. */
function pathPort(text: string): { path: string; port: string } | null {
  const i = text.lastIndexOf(':')
  return i > 0 ? { path: text.slice(0, i), port: text.slice(i + 1) } : null
}

/**
 * What a recorded web entry says about the way (the access entry's `via`, `kubernetes`, `aws_ssm`, `gcp_iap`,
 * `azure_bastion`, in the forms of `WebKube::from_entry` and its siblings in crates/web-tools/src/tunnel.rs). The binding
 * (context, profile, project, subscription) is never part of an entry: it is the record's on each core.
 */
export function wayOfEntry(e: Pick<AccessEntry, 'via'> & Partial<Record<'kubernetes' | 'aws_ssm' | 'gcp_iap' | 'azure_bastion', string | null>>): WayDraft {
  if (e.kubernetes) {
    const pp = pathPort(e.kubernetes)
    const [namespace = '', object = 'service', ...rest] = (pp?.path ?? '').split('/')
    return { ...emptyWay('kubernetes'), namespace, object: object === 'pod' ? 'pod' : 'service', name: rest.join('/'), port: pp?.port ?? '' }
  }
  if (e.aws_ssm) {
    const pp = pathPort(e.aws_ssm)
    const [instanceId = '', ...host] = (pp?.path ?? '').split('/')
    return { ...emptyWay('aws_ssm'), instanceId, remoteHost: host.join('/'), port: pp?.port ?? '' }
  }
  if (e.gcp_iap) {
    const pp = pathPort(e.gcp_iap)
    const [zone = '', instance = ''] = (pp?.path ?? '').split('/')
    return { ...emptyWay('gcp_iap'), zone, instance, port: pp?.port ?? '' }
  }
  if (e.azure_bastion) {
    const pp = pathPort(e.azure_bastion)
    const [bastionGroup = '', bastion = '', vmGroup = '', vm = ''] = (pp?.path ?? '').split('/')
    return { ...emptyWay('azure_bastion'), bastionGroup, bastion, vmGroup, vm, port: pp?.port ?? '' }
  }
  if (e.via) return { ...emptyWay('ssh'), via: e.via }
  return emptyWay()
}

/** The port of a web address: its own, else 443 for https and 80 for http. */
export function urlPort(url: string): number | null {
  try {
    const u = new URL(url.trim())
    if (u.port) return Number(u.port)
    return u.protocol === 'https:' ? 443 : u.protocol === 'http:' ? 80 : null
  } catch {
    return null
  }
}

/** The binding field of a way, and the provider of a cloud account it names. */
export const BINDING: Record<Exclude<TunnelKind, 'ssh'>, { field: 'context' | 'profile' | 'project' | 'subscription'; provider: 'aws' | 'azure' | 'gcp' | null }> = {
  kubernetes: { field: 'context', provider: null },
  aws_ssm: { field: 'profile', provider: 'aws' },
  gcp_iap: { field: 'project', provider: 'gcp' },
  azure_bastion: { field: 'subscription', provider: 'azure' },
}

/** The fields each way shows, in the form's order. */
export const WAY_FIELDS: Record<TunnelKind, WayField[]> = {
  ssh: ['via', 'viaTo'],
  kubernetes: ['context', 'namespace', 'name', 'port'],
  aws_ssm: ['profile', 'instanceId', 'remoteHost', 'port'],
  gcp_iap: ['project', 'zone', 'instance', 'port'],
  azure_bastion: ['subscription', 'bastionGroup', 'bastion', 'vmGroup', 'vm', 'port'],
}

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

export type WayArgs = Pick<WebOpen, 'via' | 'viaTo' | 'kubernetes' | 'awsSsm' | 'gcpIap' | 'azureBastion'>

const NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/

/**
 * The arguments of the way, or what is wrong with its fields (checked when the person presses Connect, P15: the usual
 * ways of writing a value are accepted and normalised). `url`: the panel's address, whose port is the default port behind
 * the tunnel. `bound`: the binding may stay empty, because the core takes the one linked to the record the dialog is for.
 */
export function readWay(t: T, d: WayDraft, url: string, bound: boolean): { args: WayArgs | null; errors: Partial<Record<WayField, string>> } {
  const errors: Partial<Record<WayField, string>> = {}
  const v = (f: WayField) => d[f].trim()
  if (d.way === 'direct') return { args: {}, errors }
  if (d.way === 'ssh') {
    const via = v('via')
    if (!via) errors.via = t('web.way.error.viaNeeded')
    else if (!/^[^@\s]+@[^@\s:]+(?::\d{1,5})?$/.test(via) && !/^[^@\s]+@\[[0-9a-fA-F:]+\](?::\d{1,5})?$/.test(via)) errors.via = t('web.way.error.via')
    const to = v('viaTo')
    if (to && !/^(\[[0-9a-fA-F:]+\]|[^\s:/]+)(:\d{1,5})?$/.test(to)) errors.viaTo = t('web.way.error.viaTo')
    return Object.keys(errors).length ? { args: null, errors } : { args: { via, ...(to ? { viaTo: to } : {}) }, errors }
  }
  const typedPort = v('port')
  const port = typedPort ? Number(typedPort) : urlPort(url)
  if (typedPort && !(Number.isInteger(port) && port! >= 1 && port! <= 65535)) errors.port = t('connect.entry.portInvalid')
  else if (!port) errors.port = t('web.way.error.portNeeded')
  const binding = BINDING[d.way]
  const bind = v(binding.field)
  if (!bind && !bound) errors[binding.field] = t(`web.way.error.${binding.field}Needed`)
  const need = (f: WayField, key: string) => {
    if (!v(f)) errors[f] = t(`web.way.error.${key}`)
  }
  let args: WayArgs = {}
  if (d.way === 'kubernetes') {
    need('namespace', 'namespaceNeeded')
    need('name', d.object === 'pod' ? 'podNeeded' : 'serviceNeeded')
    if (v('namespace') && !NAME.test(v('namespace'))) errors.namespace = t('web.way.error.name', { name: v('namespace') })
    args = { kubernetes: { ...(bind ? { context: bind } : {}), namespace: v('namespace'), ...(d.object === 'pod' ? { pod: v('name') } : { service: v('name') }), port: port ?? 0 } }
  } else if (d.way === 'aws_ssm') {
    need('instanceId', 'instanceIdNeeded')
    if (v('instanceId') && !/^m?i-[0-9a-f]+$/i.test(v('instanceId'))) errors.instanceId = t('web.way.error.instanceId')
    args = { awsSsm: { ...(bind ? { profile: bind } : {}), target: v('instanceId'), port: port ?? 0, ...(v('remoteHost') ? { remoteHost: v('remoteHost') } : {}) } }
  } else if (d.way === 'gcp_iap') {
    need('zone', 'zoneNeeded')
    need('instance', 'instanceNeeded')
    args = { gcpIap: { ...(bind ? { project: bind } : {}), zone: v('zone'), instance: v('instance'), port: port ?? 0 } }
  } else {
    // The VM: its resource id pasted whole, or its resource group and name, from which the id is written here. An id
    // needs the subscription; without one the core writes it from the record's linked subscription (`from_entry`).
    const vm = v('vm')
    const whole = vm.startsWith('/subscriptions/')
    need('bastionGroup', 'bastionGroupNeeded')
    need('bastion', 'bastionNeeded')
    if (!whole) need('vmGroup', 'vmGroupNeeded')
    need('vm', 'vmNeeded')
    if (!whole && !bind && bound && !errors.vm && !errors.vmGroup) errors.subscription = t('web.way.error.subscriptionForVm')
    const target = whole ? vm : `/subscriptions/${bind}/resourceGroups/${v('vmGroup')}/providers/Microsoft.Compute/virtualMachines/${vm}`
    args = { azureBastion: { ...(bind ? { subscription: bind } : {}), bastion: v('bastion'), resourceGroup: v('bastionGroup'), target, port: port ?? 0 } }
  }
  return Object.keys(errors).length ? { args: null, errors } : { args, errors }
}

/** The ways a web entry of a record can have: a host is reached directly or through SSH, a cluster or a cloud account only
 *  through the forward of its own kind (`web_fits` in crates/services/src/access.rs). */
export function recordedWays(record: { kind?: string | null; provider?: string | null } | null | undefined): readonly WebWay[] {
  if (record?.kind === 'cluster') return ['kubernetes']
  if (record?.kind === 'cloud_account') return [record.provider === 'azure' ? 'azure_bastion' : record.provider === 'gcp' ? 'gcp_iap' : 'aws_ssm']
  return ['direct', 'ssh']
}

/** The field of `kb_access_set` that holds each tunnel. */
const ENTRY_FIELD = { ssh: 'via', kubernetes: 'kubernetes', aws_ssm: 'awsSsm', gcp_iap: 'gcpIap', azure_bastion: 'azureBastion' } as const
export type EntryTunnelFields = Partial<Record<(typeof ENTRY_FIELD)[TunnelKind], string>>

/**
 * The tunnel of the form as a web entry records it, or what is wrong with its fields. An entry never holds the binding (it
 * is the record's on each core), so the form does not ask for it. An SSH end is recorded with its port. `subscription`:
 * the one of the record, so a VM's resource ID of another subscription is refused instead of losing it.
 */
export function readEntryWay(t: T, d: WayDraft, url: string, subscription: string | null): { fields: EntryTunnelFields | null; errors: Partial<Record<WayField, string>> } {
  if (d.way === 'direct') return { fields: {}, errors: {} }
  const binding = d.way === 'ssh' ? null : BINDING[d.way].field
  const { args, errors } = readWay(t, { ...d, viaTo: '', ...(binding ? { [binding]: subscription || 'linked' } : {}) }, url, true)
  if (!args) return { fields: null, errors }
  const vm = /^\/subscriptions\/([^/]+)\/resourceGroups\/[^/]+\/providers\/Microsoft\.Compute\/virtualMachines\/[^/]+$/i.exec(args.azureBastion?.target ?? '')
  if (args.azureBastion && !vm) return { fields: null, errors: { vm: t('web.way.error.vmId') } }
  if (vm && subscription && vm[1]!.toLowerCase() !== subscription.toLowerCase()) return { fields: null, errors: { vm: t('web.way.error.vmElsewhere') } }
  const text = args.via ? (/:\d+$/.test(args.via.replace(/\[[^\]]*\]/, '')) ? args.via : `${args.via}:22`) : (argsTunnel(args)?.remote ?? '')
  return { fields: { [ENTRY_FIELD[d.way]]: text }, errors }
}

/** Whether the draft says the same as the entry it was read from: the entry's own way then needs no arguments. */
export function sameWay(a: WayDraft, b: WayDraft): boolean {
  return (Object.keys(a) as (keyof WayDraft)[]).every((k) => String(a[k]).trim() === String(b[k]).trim())
}

// ---- the tunnel of a session

export interface RowTunnel {
  kind: TunnelKind
  /** The SSH end (`account@host:port`), the context, the AWS profile, the Google Cloud project or the Azure subscription. */
  through: string
  /** What it reaches: `host:port` as the SSH host sees it, `<namespace>/<service|pod>/<name>:<port>`,
   *  `<instance>[/<host>]:<port>`, `<zone>/<instance>:<port>`, `<bastion group>/<bastion>/<VM group>/<VM>:<port>`. */
  remote: string
}

/** The tunnel of a web session's row (`web.via` and its siblings, crates/services/src/sessions.rs `WebPageView`). */
export function rowTunnel(s: Pick<SessionRow, 'kind' | 'web'>): RowTunnel | null {
  const w = s.kind === 'web' ? s.web : null
  if (!w) return null
  if (w.via) return { kind: 'ssh', through: w.via, remote: w.via_remote ?? '' }
  if (w.kubernetes) return { kind: 'kubernetes', through: w.kubernetes, remote: w.kubernetes_forward ?? '' }
  if (w.aws_ssm) return { kind: 'aws_ssm', through: w.aws_ssm, remote: w.aws_ssm_forward ?? '' }
  if (w.gcp_iap) return { kind: 'gcp_iap', through: w.gcp_iap, remote: w.gcp_iap_forward ?? '' }
  if (w.azure_bastion) return { kind: 'azure_bastion', through: w.azure_bastion, remote: w.azure_bastion_forward ?? '' }
  return null
}

/** The tunnel of the arguments of an attempt, in the same shape (the Connect dialog's progress). */
export function argsTunnel(a: WayArgs): RowTunnel | null {
  if (a.via) return { kind: 'ssh', through: a.via, remote: a.viaTo ?? '' }
  if (a.kubernetes) return { kind: 'kubernetes', through: a.kubernetes.context ?? '', remote: `${a.kubernetes.namespace}/${a.kubernetes.pod ? 'pod' : 'service'}/${a.kubernetes.pod ?? a.kubernetes.service}:${a.kubernetes.port}` }
  if (a.awsSsm) return { kind: 'aws_ssm', through: a.awsSsm.profile ?? '', remote: `${a.awsSsm.target}${a.awsSsm.remoteHost ? `/${a.awsSsm.remoteHost}` : ''}:${a.awsSsm.port}` }
  if (a.gcpIap) return { kind: 'gcp_iap', through: a.gcpIap.project ?? '', remote: `${a.gcpIap.zone}/${a.gcpIap.instance}:${a.gcpIap.port}` }
  if (a.azureBastion) {
    const vm = a.azureBastion.target.split('/')
    return { kind: 'azure_bastion', through: a.azureBastion.subscription ?? '', remote: `${a.azureBastion.resourceGroup}/${a.azureBastion.bastion}/${vm[4] ?? ''}/${vm[8] ?? ''}:${a.azureBastion.port}` }
  }
  return null
}

/** The way of a recorded entry in the same shape; the binding is the record's, so it is left empty. */
export function entryTunnel(e: Parameters<typeof wayOfEntry>[0]): RowTunnel | null {
  if (e.kubernetes) return { kind: 'kubernetes', through: '', remote: e.kubernetes }
  if (e.aws_ssm) return { kind: 'aws_ssm', through: '', remote: e.aws_ssm }
  if (e.gcp_iap) return { kind: 'gcp_iap', through: '', remote: e.gcp_iap }
  if (e.azure_bastion) return { kind: 'azure_bastion', through: '', remote: e.azure_bastion }
  if (e.via) return { kind: 'ssh', through: e.via, remote: '' }
  return null
}

/** What the tunnel reaches, in words the person knows: "service grafana in monitoring, port 3000". */
export function remoteText(t: T, r: RowTunnel): string {
  const pp = pathPort(r.remote)
  const parts = (pp?.path ?? r.remote).split('/')
  const port = pp?.port ?? ''
  switch (r.kind) {
    case 'ssh':
      return r.remote ? t('web.way.remote.ssh', { target: r.remote }) : ''
    case 'kubernetes':
      return t(parts[1] === 'pod' ? 'web.way.remote.pod' : 'web.way.remote.service', { name: parts.slice(2).join('/'), namespace: parts[0], port })
    case 'aws_ssm':
      return parts[1] ? t('web.way.remote.ssmHost', { instance: parts[0], host: parts.slice(1).join('/'), port }) : t('web.way.remote.ssm', { instance: parts[0], port })
    case 'gcp_iap':
      return t('web.way.remote.iap', { instance: parts[1] ?? '', zone: parts[0], port })
    case 'azure_bastion':
      return t('web.way.remote.bastion', { vm: parts[3] ?? '', bastion: parts[1] ?? '', port })
  }
}

/** The tunnel in one line: "Through Kubernetes (context prod): service grafana in monitoring, port 3000". */
export function tunnelLine(t: T, r: RowTunnel): string {
  const what = remoteText(t, r)
  const how = r.through ? t(`web.way.through.${r.kind}`, { through: r.through }) : t(`web.way.throughBare.${r.kind}`)
  return what ? t('web.way.line', { how, what }) : how
}

// ---- failures

/** The command that renews a login, read from the core's sentence ("... log in again with: <command>. PartnerIT ..."). */
export function loginCommandIn(detail: string): string | null {
  const m = /with: (.+?)\. PartnerIT never/.exec(detail)
  return m ? m[1]!.trim() : null
}

/** The usual command for a way's login, when the core's sentence names none. */
export function loginCommandFor(way: TunnelKind, binding: string | null): string | null {
  if (way === 'aws_ssm') return binding ? `aws sso login --profile ${binding}` : 'aws sso login'
  if (way === 'gcp_iap') return 'gcloud auth login'
  if (way === 'azure_bastion') return 'az login'
  return null
}

/** The kinds of `user_web_open_failed` that only a tunnel has, or that a tunnel changes the meaning of. */
const TUNNEL_KINDS = new Set(['timed_out', 'usage', 'forward_failed', 'outside_workspace', 'no_operator_window'])

/**
 * Why a web panel did not open, in words that say what to do (`user_web_open_failed` `{kind, detail}`), for the way the
 * attempt took (`tunnel`: the one the person chose, or the one the entry records; `args`: what was sent). A login that
 * expired names the command to run in the person's own terminal; PartnerIT never runs it. Returns the text, and the
 * command to copy when there is one. `null`: no word of this module fits; the caller uses the general text of the error.
 */
export function wayProblem(t: T, te: Te, err: ApiError, tunnel: RowTunnel | null, args: WayArgs): { text: string; command: string | null } | null {
  if (err.code !== 'user_web_open_failed') return null
  const data = (err.data ?? {}) as { kind?: string; detail?: string }
  const kind = String(data.kind ?? '')
  const detail = String(data.detail ?? '')
  const way = tunnel?.kind ?? null
  if (kind === 'login_expired') {
    const binding = args.awsSsm?.profile ?? args.gcpIap?.project ?? args.azureBastion?.subscription ?? (tunnel?.through || null)
    const command = loginCommandIn(detail) ?? (way ? loginCommandFor(way, binding) : null)
    return { text: t(`web.way.problem.login_expired.${way && way !== 'ssh' && way !== 'kubernetes' ? way : 'any'}`), command }
  }
  if (kind === 'tool_missing') {
    const extension = /az extension add --name bastion/.test(detail)
    const plugin = /SessionManagerPlugin|session-manager-plugin/i.test(detail)
    const key = way === 'azure_bastion' && extension ? 'bastionExtension' : way === 'aws_ssm' && plugin ? 'ssmPlugin' : way && way !== 'ssh' ? way : null
    return key ? { text: t(`web.way.problem.tool_missing.${key}`), command: extension ? 'az extension add --name bastion' : null } : null
  }
  if (!way && TUNNEL_KINDS.has(kind)) return null
  const own = `web.way.problem.${kind}`
  if (te(own)) return { text: t(own, { detail, through: tunnel?.through ?? '' }), command: null }
  // A tunnel that did not open for a reason only its program knows: the core's own sentence (fixed English text, never the
  // program's output), after the window's words.
  if (way && (kind === 'forward_failed' || kind === 'no_tunnel')) return { text: t('web.way.problem.failed', { detail }), command: null }
  return null
}

// ---- the end and the restarts of a session's tunnel (`WebTunnelState`, job-kti1)

/** The program that runs each tunnel on the core's computer, as the person calls it. */
export const TUNNEL_PROGRAM: Record<TunnelKind, string> = { ssh: 'ssh', kubernetes: 'kubectl', aws_ssm: 'aws', gcp_iap: 'gcloud', azure_bastion: 'az' }

const minutes = (secs: number | null): number => Math.max(1, Math.round((secs ?? 120) / 60))

/**
 * Why the tunnel of a session that is gone failed or ended, and what the person can do about it, in two sentences or
 * three. A code this window does not know is named, and the way to its explanation with it.
 */
export function tunnelEndText(t: T, te: Te, r: RowTunnel, s: WebTunnelState): string {
  const program = TUNNEL_PROGRAM[r.kind]
  const named = { program, through: r.through, command: loginCommandFor(r.kind, r.through || null) ?? '', n: s.restart_limit ?? s.restarts, minutes: minutes(s.restart_window_secs) }
  const failed = s.state === 'failed'
  const what = failed ? 'failed' : s.reason === 'restart_failed' ? 'restartFailed' : s.reason === 'restarts_exhausted' ? (named.n ? 'exhausted' : 'exhaustedBare') : 'ended'
  // An end has its cause apart from what the core did about it; a failure's reason is the cause.
  const code = (failed ? s.reason : s.cause) ?? (failed ? 'failed' : 'ended')
  const why = [`${code}.${r.kind}`, `${code}.any`].map((k) => `web.tunnel.why.${k}`).find((k) => te(k))
  return `${t(`web.tunnel.end.${what}`, named)} ${why ? t(why, named) : t('web.tunnel.why.unknown', { ...named, code })}`
}

/** That the core started the tunnel's program again. Whether it is through is not known, so the text does not say it. */
export const tunnelRestartText = (t: T, kind: TunnelKind, s: WebTunnelState, time: string): string =>
  t('web.tunnel.restarted', { program: TUNNEL_PROGRAM[kind], time, n: s.restarts, limit: s.restart_limit ?? s.restarts, minutes: minutes(s.restart_window_secs) })

/** How long a restart is told about: long enough to be read, and over once the page answers again. */
export const RESTART_SHOWN_MS = 30_000

/** Per session: the last restart seen (`restarted_at_ms`, the core's clock), and when, on this page's clock. */
export type RestartsSeen = Map<string, { at: number | null; since: number }>

/**
 * Takes in the rows as they are now. The core's clock may differ from this computer's, so a restart that comes while the
 * row is known counts from its arrival; only one found with the row (the page was reloaded) relies on both clocks.
 */
export function noteRestarts(seen: RestartsSeen, rows: readonly { key: string; state: WebTunnelState }[], now: number, wall: number): void {
  const keys = new Set(rows.map((r) => r.key))
  for (const key of [...seen.keys()]) if (!keys.has(key)) seen.delete(key)
  for (const { key, state } of rows) {
    const at = state.restarts > 0 ? state.restarted_at_ms : null
    const known = seen.get(key)
    if (known && known.at === at) continue
    seen.set(key, { at, since: known || at === null ? now : now - Math.max(0, wall - at) })
  }
}

export const restartShown = (seen: RestartsSeen, key: string, now: number): boolean => {
  const r = seen.get(key)
  return Boolean(r && r.at !== null && now - r.since < RESTART_SHOWN_MS)
}
