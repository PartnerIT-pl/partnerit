// Translated texts for things that come from Rust as codes plus data.
import { CLOUD_BASES, CLOUD_SKIPS } from './cloud-notes'
import { doubtKey } from './cluster-doubts'
import { callTitle } from './call-titles'
import type { HeldMenu } from './held-menu'
import { RISK_NAMES } from './risk-names'
import type { AgentEnded, AgentView, ApiError, ApprovalEndedData, HoldOrigin, HoldSection, NotGuardedBecause } from './api'
import { connectError } from './connect-errors'
import { errorNumber } from './entra-rules'
import type { CloseInfo } from './terminal-session'
import { decimal } from './datetime'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

/** Why the core did not open a connection of a session's browser on this computer (the relay rule's `reason`), in words;
 *  a reason without a text of its own (`no_session`, `invalid_target`, ...) reads as "not an allowed site". */
export function relayReasonText(t: T, te: Te, reason: unknown): string {
  const key = `web.relay.reason.${typeof reason === 'string' ? reason : ''}`
  return t(te(key) ? key : 'web.relay.reason.other')
}

/** Why a sign-in with a Microsoft Entra account failed (the `kind` of a connect or of a session), with Microsoft's or the
 *  server's number when there is one; null for another kind. */
function entraText(t: T, te: Te, data: Record<string, unknown>): string | null {
  const key = `rdp.entra.error.${String(data.kind ?? '')}`
  if (!te(key)) return null
  const number = errorNumber(String(data.detail ?? ''))
  return number ? `${t(key)} ${t('rdp.entra.number', { number })}` : t(key)
}

/** `errors.<code>` with the error's data as named values; an unknown code falls back to a generic text. */
export function errorText(t: T, te: Te, e: ApiError): string {
  if (e.code === 'approval_ended') return t('errors.approval_ended', { how: holdEndText(t, te, (e.data ?? {}) as Partial<ApprovalEndedData>) })
  const key = `errors.${e.code}`
  const data = (e.data && typeof e.data === 'object' ? e.data : {}) as Record<string, unknown>
  // The tools did not start: the reason's own code (`tools.short.<code>`), in words; the English detail stays in the
  // workspace's message (ToolsFailed.vue).
  if (e.code === 'tools_failed') {
    const short = `tools.short.${String(data.code ?? 'other')}`
    return t(key, { reason: t(te(short) ? short : 'tools.short.other') })
  }
  if (e.code === 'session_failed' || e.code === 'user_rdp_open_failed') {
    const entra = entraText(t, te, data)
    if (entra) return entra
  }
  // A session action refused for a reason of its own (`data.kind`, e.g. `view_not_open`): that reason in words.
  if (e.code === 'session_failed' && typeof data.kind === 'string' && te(`errors.session_failed_kind.${data.kind}`)) {
    return t(`errors.session_failed_kind.${data.kind}`, { ...data })
  }
  // The person's own SSH session did not open (job-w646.3): the reason's own words where the window has them (no
  // address, no account, a bad target, no such entry), else ssh's own failure with its detail.
  if (e.code === 'user_ssh_open_failed') {
    const kind = `errors.user_ssh_open_failed_kind.${String(data.kind ?? '')}`
    return te(kind) ? t(kind) : t(key, { detail: String(data.detail ?? data.kind ?? '') })
  }
  // The person's own web panel did not open (job-w646.6), or its address for the person's browser was refused.
  if (['user_web_open_failed', 'web_open_external_failed', 'user_rdp_open_failed', 'user_vnc_open_failed'].includes(e.code)) {
    const known = /^user_(rdp|vnc)_/.test(e.code) && connectError(String(data.detail ?? ''))
    if (known) return t(`connect.error.${known.key}`, known.named)
    const kind = `errors.${e.code}_kind.${String(data.kind ?? '')}`
    return te(kind) ? t(kind) : t(key, { detail: String(data.detail ?? data.kind ?? '') })
  }
  // The person's console did not open (job-il3, job-bcth): each reason in words; the group, the program and the core come
  // out of the core's sentence (serial-line.ts). What the network or the system said stays with those it explains.
  if (e.code === 'user_console_open_failed') {
    const [kind, detail] = [String(data.kind ?? ''), String(data.detail ?? '')]
    // The core names what it can as fields of their own; a core's label is shown without its instance.
    const given = (v: unknown) => (typeof v === 'string' && v ? v : null)
    const named = { group: given(data.group), program: given(data.program), core: given(data.core)?.replace(/ \(.*\)$/, '') ?? null }
    const own = kind === 'serial_port_denied' && !named.group ? 'serial_port_denied_any' : kind === 'serial_port_busy' && named.program ? 'serial_port_busy_by' : kind === 'other_core' && !named.core ? 'other_core_any' : kind
    const text = `errors.${e.code}_kind.${own}`
    return te(text) ? t(text, { ...named, detail }) : t(key, { detail: detail || kind })
  }
  // A connection of a session's browser on this computer the core did not open: the relay rule's reason, in words.
  if (e.code === 'relay_refused') return t(key, { reason: relayReasonText(t, te, data.reason) })
  // A size limit is a count of bytes: said in the window's units (`file_too_large`, `clipboard_too_large`).
  const named = typeof data.limit === 'number' ? { ...data, limit: formatSize(data.limit) } : data
  return te(key) ? t(key, { detail: '', reason: '', platform: '', limit: '', rule: '', ...named }) : t('errors.unknown', { detail: e.code })
}

const CONSOLE_ENDS = ['client_disconnected', 'agent_disconnected', 'connection_closed', 'network_lost', 'port_gone', 'login_ended', 'core_stopped', 'ended_all', 'host_refused', 'failed']

/** Why a terminal ended: "exited (code)", "killed", and so on. A device's console runs no program, so it has no exit code. */
export function closeText(t: T, c: CloseInfo, console = false): string {
  if (console && (c.reason === 'exited' || c.reason === 'killed')) return t('console.ended')
  // A console's end carries the core's code (crates/console/src/transport.rs `End`); the window's own loss of the link stays.
  if (console && CONSOLE_ENDS.includes(c.reason)) return t(`console.end.${c.reason}`)
  switch (c.reason) {
    case 'exited':
      return c.signal != null ? t('terminal.closed.signaled', { signal: c.signal }) : t('terminal.closed.exited', { code: c.exit_code ?? 0 })
    case 'killed':
    case 'server_stop':
    case 'connection_lost':
      return t(`terminal.closed.${c.reason}`)
    default:
      return t('terminal.closed.unknown', { reason: c.reason })
  }
}

/**
 * How an agent's program ended by itself, as a sentence: "Claude Code ended with an error (exit code 3)." `cli` is the
 * translated name of the CLI.
 */
export function agentEndText(t: T, cli: string, e: Pick<AgentEnded, 'reason' | 'exit_code' | 'signal'>): string {
  if (e.signal != null && (e.reason === 'killed' || e.reason === 'exited')) return t('agent.ended.signal', { cli, signal: e.signal })
  if (e.reason === 'exited' && e.exit_code === 0) return t('agent.ended.clean', { cli })
  if (e.reason === 'exited' && e.exit_code != null) return t('agent.ended.failed', { cli, code: e.exit_code })
  if (e.reason === 'killed') return t('agent.ended.killed', { cli })
  if (e.reason === 'connection_lost') return t('agent.ended.connectionLost', { cli })
  return t('agent.ended.unknown', { cli })
}

/**
 * A size in bytes in the gate's units (`4.0 KB`), with the decimal separator of the interface language (`4,0 KB` in
 * Polish); the units themselves are the same in both languages.
 */
export function formatSize(bytes: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let n = bytes
  let i = 0
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024
    i++
  }
  return i === 0 ? `${decimal(n, 0)} B` : `${decimal(n, 1)} ${units[i]}`
}

/** `m:ss`. */
export function formatTime(ms: number): string {
  const s = Math.ceil(ms / 1000)
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`
}

/** Where a held command runs: what it is in words, and the address or directory as a literal of its own. */
export function originParts(t: T, o: HoldOrigin): { label: string; detail: string | null } {
  switch (o.kind) {
    case 'ssh':
      return o.target
        ? { label: t('approvals.origin.sshSession', { session: o.session }), detail: o.target }
        : { label: t('approvals.origin.sshEnded', { session: o.session }), detail: null }
    case 'rdp':
      return o.target
        ? { label: t('approvals.origin.rdpSession', { session: o.session }), detail: o.target }
        : { label: t('approvals.origin.rdpEnded', { session: o.session }), detail: null }
    case 'vnc':
      return o.target
        ? { label: t('approvals.origin.vncSession', { session: o.session }), detail: o.target }
        : { label: t('approvals.origin.vncEnded', { session: o.session }), detail: null }
    case 'console':
      return o.target
        ? { label: t('console.origin.open', { session: o.session }), detail: o.target }
        : { label: t('console.origin.ended', { session: o.session }), detail: null }
    case 'web':
      return o.origin
        ? { label: t('approvals.origin.webSession', { session: o.session }), detail: o.origin }
        : { label: t('approvals.origin.webEnded', { session: o.session }), detail: null }
    case 'local':
      return o.directory ? { label: t('approvals.origin.localIn'), detail: o.directory } : { label: t('approvals.origin.localUnknown'), detail: null }
    default:
      // The one origin of the core that has no kind of its own (`hold_view`, crates/services/src/services.rs).
      return { label: o.origin === 'display session' ? t('approvals.origin.display') : t('approvals.origin.other', { origin: o.origin }), detail: null }
  }
}

/** How a held command stopped waiting without this person's decision, as a short phrase ("Nobody answered in time"). */
export function holdEndText(t: T, te: Te, h: Partial<Pick<ApprovalEndedData, 'state' | 'reason'>>): string {
  const how = h.reason === 'panel' ? (h.state === 'approved' ? 'approvedElsewhere' : 'refusedElsewhere') : h.reason
  const key = `approvals.ended.how.${how}`
  return t(te(key) ? key : 'approvals.ended.how.other')
}

/** Where a held command runs, in one line: the address where there is one, else the place in words. */
export function originLine(t: T, o: HoldOrigin): string {
  const { label, detail } = originParts(t, o)
  return detail && o.kind !== 'local' ? detail : [label, detail].filter(Boolean).join(' ')
}

const str = (v: unknown) => (v == null ? '' : String(v))
const list = (v: unknown) => (Array.isArray(v) ? v.map(String).join(' ') : '')

/**
 * The measured outcome of one section, translated where the page knows the kind; else the gate's English summary. `web`:
 * the hold comes from a web session, whose actions are on a page, not on a remote desktop.
 */
/** The labels of an action that is not measured. For typed text and keys they are the risks the guards found, which have
 *  names here (`approvals.risk.*`, compared with the core's in scripts/check-window-words.mjs); of a click, the element's own words. */
const RISKS = new Set(['type_into_terminal', 'type_into_desktop', 'send_keys', 'other'])
function riskNames(t: T, o: Record<string, unknown>, menu?: HeldMenu | null): string {
  const labels = (Array.isArray(o.labels) ? o.labels.map(String) : []).filter((k) => k !== menu?.says)
  if (!RISKS.has(str(o.action)) || !labels.length) return list(labels)
  return `(${labels.map((k) => (RISK_NAMES.has(k) ? t(`approvals.risk.${k}`) : k)).join(', ')})`
}

/** `menu`: the entry the input chooses, which the card names above; here stay the other risks. */
export function outcomeText(t: T, s: HoldSection, web = false, menu?: HeldMenu | null): string {
  const o = s.outcome
  switch (o.kind) {
    case 'remove_files':
      return o.capped_at != null
        ? t('approvals.outcome.remove_files_capped', { limit: str(o.capped_at) })
        : t('approvals.outcome.remove_files', { files: str(o.files), size: formatSize(Number(o.bytes ?? 0)) })
    case 'remove_nothing':
      return t('approvals.outcome.remove_nothing', { targets: list(o.targets) })
    case 'remove_empty_paths':
      return t('approvals.outcome.remove_empty_paths', { paths: str(o.paths) })
    case 'remove_no_paths':
      return t('approvals.outcome.remove_no_paths')
    case 'remove_dynamic_path':
      return t('approvals.outcome.remove_dynamic_path', { label: str(o.label) })
    case 'directory_not_found':
      return t('approvals.outcome.directory_not_found', { label: str(o.label), dir: str(o.dir) })
    case 'forced':
      return t('approvals.outcome.forced')
    case 'failed':
      return t('approvals.outcome.failed', { title: callTitle(t, str(o.title)) })
    case 'too_many_fragments':
      return t('approvals.outcome.too_many_fragments', { title: callTitle(t, str(o.title)) })
    case 'unmeasured':
      if (menu) return [t('approvals.menu.unmeasured'), riskNames(t, o, menu)].filter(Boolean).join(' ')
      return t('approvals.outcome.unmeasured', { what: t(`approvals.${web ? 'actionWeb' : 'action'}.${str(o.action)}`), labels: riskNames(t, o) })
    case 'cloud': {
      const { effect, count } = cloudParts(t, s)!
      return count ? `${effect}. ${count}` : effect
    }
    default:
      return s.summary
  }
}

/** The impact of a command on a cluster or an account in its two parts: what it does, and how much the cluster said it affects
 *  when the command was measured (job-yi5c). Null for any other impact. */
export function cloudParts(t: T, s: { outcome: Record<string, unknown> }): { effect: string; count: string } | null {
  const o = s.outcome
  if (o.kind !== 'cloud') return null
  const m = o.measured as { of?: string; count?: number } | undefined
  return {
    effect: t(`approvals.outcome.cloud.${str(o.effect)}`, { label: str(o.label) }),
    count: m ? t(m.of === 'pods' ? 'approvals.outcome.cloud_pods' : 'approvals.outcome.cloud_objects', { count: str(m.count) }) : '',
  }
}

/** The cluster or the account a held command acts on, from its note `cloud_cluster`: the name with its systems, the
 *  production mark, and why the name may be wrong. Without a name PartnerIT does not know it, and that is said. */
export function clusterOf(t: T, n: Record<string, unknown>): { known: boolean; account: boolean; what: string; production: boolean; doubt: string } {
  const account = n.account === true
  const kind = account ? 'account' : 'cluster'
  if (typeof n.cluster !== 'string') return { known: false, account, what: t('approvals.cluster.unknown'), production: false, doubt: '' }
  const systems = Array.isArray(n.systems) ? n.systems.map(String) : []
  const doubt = str(n.doubt)
  const key = doubtKey(doubt, account)
  return {
    known: true,
    account,
    what: systems.length ? t(`approvals.cluster.${kind}`, { name: n.cluster, systems: systems.join(', ') }) : t(`approvals.cluster.${kind}Alone`, { name: n.cluster }),
    production: n.production === true,
    doubt: key ? t(`approvals.cluster.doubt.${key}`) : doubt,
  }
}

/**
 * A note under a section, translated where the page knows the kind; else the gate's English text. A held web action has
 * the note `web_unmeasured` (job-jmb). `web`: the hold comes from a web session; a hold recorded before job-jmb carries
 * that note as `command_error`.
 */
export function noteText(t: T, n: { kind: string; text: string } & Record<string, unknown>, web = false): string {
  switch (n.kind) {
    case 'gui_label':
      return t('approvals.note.gui_label', { label: str(n.label) })
    case 'web_unmeasured':
      return t('approvals.note.web_unmeasurable')
    case 'console_unmeasured':
      return t('console.unmeasured')
    case 'command_error':
      return web ? t('approvals.note.web_unmeasurable') : n.text
    case 'timed_out':
      return t('approvals.note.timed_out', { seconds: str(n.seconds) })
    case 'count_capped':
      return t('approvals.note.count_capped', { limit: str(n.limit) })
    case 'measurement_failed':
      return t('approvals.note.measurement_failed', { reason: str(n.reason) })
    case 'paths_missing':
    case 'typed_without_guard':
    case 'no_rule':
    case 'no_rule_forced':
    case 'cd_dash':
    case 'no_paths':
    case 'too_many_fragments':
      return t(`approvals.note.${n.kind}`)
    case 'directory_not_found':
      return t('approvals.note.directory_not_found', { dir: str(n.dir) })
    case 'dynamic_path':
      return t('approvals.note.dynamic_path', { paths: list(n.paths) })
    case 'paths':
      return t('approvals.note.paths', { targets: list(n.targets) })
    // A cluster or cloud command (job-iwj4.2): the context, namespace or profile it names, or that it names none.
    case 'cloud_scope':
      return n.value == null ? t(`approvals.note.cloud_unnamed.${str(n.scope)}`) : t(`approvals.note.cloud_named.${str(n.scope)}`, { value: str(n.value) })
    // The cluster or the account behind it, from the knowledge base (job-iwj4.5).
    case 'cloud_cluster': {
      const c = clusterOf(t, n)
      return [c.what, c.production ? t('approvals.cluster.production') : '', c.doubt].filter(Boolean).join(' ')
    }
    case 'cloud_warning':
      return t(`approvals.note.cloud_warning.${str(n.about)}`)
    case 'cloud_basis':
      return CLOUD_BASES.has(str(n.basis)) ? t(`approvals.note.cloud_basis.${str(n.basis)}`) : n.text
    case 'cloud_unmeasured': {
      // A core without the measurement of kubectl (up to 0.3.1) sends no reason, and its own sentence; a newer one may know more reasons.
      const reason = str(n.reason)
      if (!CLOUD_SKIPS.has(reason)) return n.text
      const why = t(`approvals.note.cloud_skip.${reason}`)
      return n.preview == null ? why : `${why} ${t('approvals.note.cloud_preview', { preview: str(n.preview) })}`
    }
    default:
      return n.text
  }
}

/** A path in pieces that each end with its separator, so a wrapped path breaks between directories before it breaks in a name. */
export const pathParts = (path: string): string[] => path.match(/[^\\/]*[\\/]|[^\\/]+$/g) ?? []

/** A command in pieces between which a line may break: after a space and after a separator of a path, so a wrapped command
 *  never breaks inside a name or a version ("partnerit-core-0.3.0"). Joined again they are the command. */
export const commandParts = (command: string): string[] => command.match(/[^\s\\/]*[\s\\/]+|[^\s\\/]+$/g) ?? []

const NOT_GUARDED: Record<NotGuardedBecause, string> = { no_session_start: 'noHooks', tools_lost: 'toolsLost', tools_not_connected: 'noTools', prompts_not_checked: 'noPrompts' }
/** Every reason why an agent is not guarded, a sentence each: above its terminal and in the Sessions panel. An older core sends
 *  no reasons: they are told from what has reported. */
export function notGuardedWhy(t: T, a: AgentView): string {
  const codes: NotGuardedBecause[] =
    a.not_guarded_because ?? [...(a.hooks ? [] : ['no_session_start' as const]), ...(a.tools ? [] : ['tools_not_connected' as const]), ...(a.prompts === false ? ['prompts_not_checked' as const] : [])]
  // Without any hook the first reason says it; the one of the prompts is for hooks that report while theirs does not.
  return codes
    .filter((c) => c in NOT_GUARDED && !(c === 'prompts_not_checked' && codes.includes('no_session_start')))
    .map((c) => t(`agent.guard.${NOT_GUARDED[c]}`))
    .join(' ')
}
