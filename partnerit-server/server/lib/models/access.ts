// The key family `access.<protocol>[<id>].<field>` (how a host is reached) on the server: the check of one fact on intake and
// the grouping of a host's facts into entries for the page. A port of crates/kb/src/access.rs (`check_fact`, `group`): the
// server applies the same rules as the core, so an upload from another core cannot plant an entry the core would refuse
// (a malformed key, a field the writer may not write, a secret, a URL with user information or a query).
//
// Deliberate differences from the core:
//  - the secret detector is the server's small second line of defence (server/lib/secret-check.ts); the core's full detector
//    has run before the upload;
//  - a collector that reads the host's configuration is checked as a writer of its own (it may write every field except
//    `retired`, `reached_from` and `last_used`); the core does not check its own collectors' facts, the server checks what arrives;
//  - a context or profile arrives as a collected fact of the collector `connection.<protocol>`, so for the protocols `k8s` and
//    `cloud` the writers `connection` and `configuration` are the core's check (the core's `Writer::Check`);
//  - `verified_at` must be a whole timestamp as the core writes it; the core's own check of its shape is looser;
//  - the core's rules for a fact that came from another core (`Origin`: it never wins over this core's, needs a confirmation,
//    cannot retire what this core supports; the source flags `elsewhere` and `by_agent`) are not carried: the server has no
//    core of its own, so every upload is what its sender says;
//  - the core's `replaces`, `default_id` and `binding_id` are not needed: the server writes no entry.
// The lists and limits below are compared with access.rs by tests/access-drift-unit.ts.
import { findSecret } from '../secret-check'

export const ACCESS_PREFIX = 'access.'
export const ACCESS_PROTOCOLS = ['ssh', 'rdp', 'vnc', 'web', 'telnet', 'serial'] as const
export const ACCESS_FIELDS = ['address', 'port', 'display', 'url', 'product', 'label', 'account', 'domain', 'via', 'kubernetes', 'aws_ssm', 'gcp_iap', 'azure_bastion', 'core', 'serial_port', 'line', 'ready_lines', 'reached_from', 'last_used', 'retired'] as const
export const MAX_ACCESS_ID = 32

/** The protocols whose entries are bindings: the context (or profile) with which one core reaches a cluster (or a cloud account). */
export const BINDING_PROTOCOLS = ['k8s', 'cloud'] as const
export const isBindingProtocol = (protocol: string): boolean => (BINDING_PROTOCOLS as readonly string[]).includes(protocol)
export const K8S_FIELDS = ['core', 'config', 'context', 'server', 'identity', 'rights', 'client_version', 'state', 'verified_at', 'label', 'last_used', 'retired'] as const
export const CLOUD_FIELDS = ['core', 'config', 'profile', 'region', 'identity', 'login', 'state', 'verified_at', 'label', 'last_used', 'retired'] as const
/** The fields an entry of `protocol` can have, in the order the view lists them. */
export const accessFields = (protocol: string): readonly string[] => (protocol === 'k8s' ? K8S_FIELDS : protocol === 'cloud' ? CLOUD_FIELDS : ACCESS_FIELDS)
export const BINDING_STATES = ['ok', 'login_expired', 'unreachable', 'moved', 'ambiguous', 'needs_person', 'tool_missing', 'failed']
export const LOGINS = ['sso', 'role', 'instance', 'static', 'process', 'unknown', 'user', 'service_principal']
/** Longest summary of rights, in bytes: a few words for each of some thirty namespaces. */
export const MAX_RIGHTS_BYTES = 1000

/** The fields that say where an entry of a protocol leads, the best first. */
export const identifyingFields = (protocol: string): readonly string[] =>
  protocol === 'web' ? ['url', 'address', 'port', 'display']
    : protocol === 'serial' ? ['serial_port', 'core', 'line', 'address'] : protocol === 'k8s' ? ['context', 'config', 'server', 'core'] : protocol === 'cloud' ? ['profile', 'config', 'region', 'core'] : ['port', 'display', 'address', 'url']
/** What a connection goes through: it decides who sees it, so it is confirmed like the address. */
export const ROUTE_FIELDS = ['via', 'kubernetes', 'aws_ssm', 'gcp_iap', 'azure_bastion']
/** What no person can confirm: written only by a connection or the core's own check, and `retired`. */
export const UNCONFIRMABLE_FIELDS = ['retired', 'reached_from', 'last_used', 'server', 'identity', 'rights', 'client_version', 'state', 'verified_at']

/** Who wrote a fact of the family; it decides which fields are allowed. */
export type AccessWriter = 'agent' | 'person' | 'connection' | 'configuration'

/** A value of a fact, as the application writes it: text, an integer, a boolean or a list of text. */
export type FactValue = string | number | boolean | string[]

/** What the person cannot empty (besides the address of a machine's entry): `clearable` of access.rs. */
export const NEVER_CLEARED = ['url', 'core', 'serial_port', 'reached_from', 'last_used', 'retired']

/** Whether the person may empty `field` of an entry of `protocol`: of a binding only their own label. */
export function clearable(protocol: string, field: string): boolean {
  if (isBindingProtocol(protocol)) return field === 'label'
  if (field === 'address') return protocol === 'web' || protocol === 'serial'
  return !NEVER_CLEARED.includes(field)
}

/** A value that says the person emptied the field: an empty text, which no other writer may record. */
export const isCleared = (value: unknown): boolean => value === ''

export const isAccessKey = (key: string): boolean => key.startsWith(ACCESS_PREFIX)

const CHANNEL = /^[a-z][a-z0-9-]{0,31}$/
const PERSON_PREFIX = 'user:'
const CONNECTION_PREFIX = 'connection.'

/** Whether the author of an agent's fact is the person (`user:<label>`). */
export const isPersonAuthor = (author: string): boolean => author.startsWith(PERSON_PREFIX)
/** The author of what an account's device relayed that names another account (see `authorOf`). */
const RELAYED_PREFIX = 'relayed-by:'

/**
 * The author a note or an agent's fact is stored under. The window writes the person's own as `user:<the account's id>`, and
 * the server knows which account brought the item (its device is bound to one account), so an author that names another
 * account, or says it relays for one, is the claim of a payload and not of a person: it is stored as what it is, an item
 * the sender relayed (`relayed-by:<the sender's account id>`), and no core shows it as the other person's own. An agent's author
 * (`<cli>:<conversation>`) and the sender's own are kept. The same rule at intake and in the rebuild.
 */
export function authorOf(author: string | null, userId: string): string | null {
  if (author === null) return null
  const claimsPerson = isPersonAuthor(author) || author.startsWith(RELAYED_PREFIX)
  if (!claimsPerson || author === `${PERSON_PREFIX}${userId}`) return author
  return `${RELAYED_PREFIX}${userId}`.slice(0, 100)
}

/** Whether a collector id is the one of a connection fact (`connection.<channel>`). */
export const isConnectionCollector = (collector: string | null | undefined): boolean => !!collector && collector.startsWith(CONNECTION_PREFIX) && CHANNEL.test(collector.slice(CONNECTION_PREFIX.length))

export interface AccessKey {
  protocol: string
  id: string
  field: string
}

export const validId = (id: string): boolean => id.length <= MAX_ACCESS_ID && /^[a-z0-9-]+$/.test(id)

/** Splits a key of the family; null when it does not have the shape, the protocol is not a channel name, the id is not valid or the field is not known. */
export function parseAccessKey(key: string): AccessKey | null {
  if (!key.startsWith(ACCESS_PREFIX)) return null
  const rest = key.slice(ACCESS_PREFIX.length)
  const open = rest.indexOf('[')
  if (open < 0) return null
  const protocol = rest.slice(0, open)
  const tail = rest.slice(open + 1)
  const close = tail.indexOf('].')
  if (close < 0) return null
  const id = tail.slice(0, close)
  const field = tail.slice(close + 2)
  if (!CHANNEL.test(protocol) || !validId(id) || !accessFields(protocol).includes(field)) return null
  return { protocol, id, field }
}

const scalarText = (value: FactValue): string | null => (Array.isArray(value) ? null : String(value).trim())

function intOf(value: unknown, min: number, max: number): number | null {
  const n = typeof value === 'number' ? value : typeof value === 'string' && /^[+-]?\d+$/.test(value.trim()) ? Number(value.trim()) : Number.NaN
  return Number.isSafeInteger(n) && n >= min && n <= max ? n : null
}

const validAccount = (s: string): boolean => [...s].length >= 1 && [...s].length <= 64 && !s.startsWith(' ') && !s.endsWith(' ') && /^[\p{Alphabetic}\p{N}._\-@$ ]+$/u.test(s)
const validAddress = (s: string): boolean => s.length > 0 && s.length <= 253 && /^[A-Za-z0-9.\-_:%]+$/.test(s)

function oneLine(s: string, max: number): string | null {
  const t = s.trim()
  return t.length === 0 || [...t].length > max || /[\u0000-\u001f\u007f-\u009f]/.test(t) ? null : t
}

/** Lower case of ASCII letters only, as the core's: another letter must not turn into an allowed one. */
const asciiLower = (s: string): string => s.replace(/[A-Z]/g, (c) => c.toLowerCase())

/** `host` and the port of `host:port`, `[v6]:port` or a bare host; the port is undefined when there is none or it is not a number. */
function splitHostPort(authority: string): { host: string; port: number | undefined } {
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']')
    if (end > 0) {
      const tail = authority.slice(end + 1)
      return { host: asciiLower(authority.slice(1, end)), port: tail.startsWith(':') ? portOf(tail.slice(1)) : undefined }
    }
  }
  if (authority.split(':').length === 2) {
    const [h, p] = authority.split(':') as [string, string]
    return { host: asciiLower(h), port: portOf(p) }
  }
  return { host: asciiLower(authority), port: undefined }
}
const portOf = (p: string): number | undefined => (/^\+?\d+$/.test(p) && Number(p) <= 65535 ? Number(p) : undefined)

/** Reduces a URL to `scheme://host[:port]/path`: no user information, query or fragment; only http and https. Null when it cannot be. */
export function reduceUrl(url: string): string | null {
  const u = url.trim()
  if (/[\s\u0000-\u001f\u007f-\u009f]/.test(u)) return null
  const at = u.indexOf('://')
  if (at < 0) return null
  const scheme = asciiLower(u.slice(0, at))
  if (scheme !== 'http' && scheme !== 'https') return null
  const rest = u.slice(at + 3).split(/[?#]/)[0] ?? ''
  const slash = rest.indexOf('/')
  let authority = slash < 0 ? rest : rest.slice(0, slash)
  const whole = slash < 0 ? '' : rest.slice(slash + 1)
  const path = whole.replace(/\/+$/, '')
  const userinfo = authority.lastIndexOf('@')
  if (userinfo >= 0) authority = authority.slice(userinfo + 1)
  const { host, port } = splitHostPort(authority)
  if (!validAddress(host)) return null
  if (authority.endsWith(':') || (authority.includes(':') && port === undefined && !authority.includes('::') && !authority.startsWith('['))) return null
  if (Buffer.byteLength(whole) > 200) return null
  const h = host.includes(':') ? `[${host}]` : host
  return `${scheme}://${h}${port === undefined ? '' : `:${port}`}${path ? `/${path}` : ''}`
}

// ---- the forwards of a web panel (`kubernetes`, `aws_ssm`, `gcp_iap`, `azure_bastion`)

/** `<path>:<port>` with a port from 1 to 65535; null when it has not that shape. */
function forwardPath(s: string): string | null {
  const at = s.lastIndexOf(':')
  if (at < 0) return null
  const port = s.slice(at + 1)
  return /^\d{1,5}$/.test(port) && Number(port) >= 1 && Number(port) <= 65535 ? s.slice(0, at) : null
}

const kubernetesNamespace = (s: string): boolean => /^[a-z0-9-]{1,63}$/.test(s) && !s.startsWith('-') && !s.endsWith('-')
const kubernetesName = (s: string): boolean => s.length <= 253 && /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(s)
const awsInstanceId = (s: string): boolean => /^(i-([0-9a-f]{8}|[0-9a-f]{17})|mi-[0-9a-f]{17})$/.test(s)
const awsRemoteHost = (s: string): boolean => /^[A-Za-z0-9_][A-Za-z0-9._-]{0,252}$/.test(s)
const gcpRegion = (s: string): boolean => s.length >= 5 && s.length <= 40 && /^[a-z][a-z0-9]*(-[a-z0-9]+)+$/.test(s) && /\d$/.test(s)
const gcpZone = (s: string): boolean => {
  const at = s.lastIndexOf('-')
  return at >= 0 && gcpRegion(s.slice(0, at)) && /^[a-z]$/.test(s.slice(at + 1))
}
const gcpInstance = (s: string): boolean => s.length <= 63 && /^[a-z]([a-z0-9-]*[a-z0-9])?$/.test(s)
const azureGroup = (s: string): boolean => /^[A-Za-z0-9._()-]{1,90}$/.test(s) && !s.startsWith('-') && !s.endsWith('.')
const azureBastionName = (s: string): boolean => s.length <= 80 && /^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9_])?$/.test(s)
const azureVm = (s: string): boolean => s.length <= 64 && /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(s) && !s.endsWith('.') && !s.endsWith('-')

/** The form of each forward, as the core checks it. */
const FORWARDS: Record<string, (s: string) => boolean> = {
  // `<namespace>/service/<name>:<port>` or `<namespace>/pod/<name>:<port>`
  kubernetes: (s) => {
    const parts = forwardPath(s)?.split('/')
    return parts?.length === 3 && kubernetesNamespace(parts[0]!) && (parts[1] === 'service' || parts[1] === 'pod') && kubernetesName(parts[2]!)
  },
  // `<instance>:<port>` or `<instance>/<host>:<port>`
  aws_ssm: (s) => {
    const path = forwardPath(s)
    if (path === null) return false
    const at = path.indexOf('/')
    return at < 0 ? awsInstanceId(path) : awsInstanceId(path.slice(0, at)) && awsRemoteHost(path.slice(at + 1))
  },
  // `<zone>/<instance>:<port>`
  gcp_iap: (s) => {
    const parts = forwardPath(s)?.split('/')
    return parts?.length === 2 && gcpZone(parts[0]!) && gcpInstance(parts[1]!)
  },
  // `<bastion resource group>/<bastion>/<VM resource group>/<VM>:<port>`
  azure_bastion: (s) => {
    const parts = forwardPath(s)?.split('/')
    return parts?.length === 4 && azureGroup(parts[0]!) && azureBastionName(parts[1]!) && azureGroup(parts[2]!) && azureVm(parts[3]!)
  },
}

/** The name of a serial port of a core's computer: `COM3` or a path under `/dev/` (`valid_serial_port`). The characters are checked in one pass and the parts by the split: one expression for both would try every way to divide the name. */
const serialPort = (s: string): boolean =>
  /^COM[1-9]\d{0,2}$/.test(s) || (s.length <= 300 && s.startsWith('/dev/') && /^[!-~]+$/.test(s) && !/['"`\\$;|&<>]/.test(s) && s.slice(5).split('/').every((p) => p !== '' && p !== '.' && p !== '..'))
/** The settings of a serial line: `9600 8N1`, with ` rtscts` or ` xonxoff` (`valid_serial_line`). */
const serialLine = (s: string): boolean => {
  const found = /^([1-9]\d{0,7}) [5-8][NOE][12](?: (?:rtscts|xonxoff))?$/.exec(s)
  return found !== null && Number(found[1]) >= 50 && Number(found[1]) <= 12_000_000
}

/**
 * Checks a fact of the family and returns its value in the stored form (a port as an integer, a URL reduced); null when the
 * fact is not valid. The writer decides which fields are allowed. Never called for a key outside the family.
 */
export function checkAccessFact(key: string, value: unknown, writer: AccessWriter): FactValue | null {
  const parsed = parseAccessKey(key)
  if (!parsed) return null
  const v: FactValue | null = typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' ? value : Array.isArray(value) && value.every((i) => typeof i === 'string') ? (value as string[]) : null
  if (v === null || findSecret(v)) return null
  const { protocol, field } = parsed
  // What the field allows the writer comes first; an emptied field is the person's alone.
  const emptied = writer === 'person' && isCleared(v) && clearable(protocol, field)
  if (isBindingProtocol(protocol)) return emptied ? '' : checkBindingFact(field, v, writer)
  if (field === 'retired' && writer !== 'person') return null
  if ((field === 'reached_from' || field === 'last_used') && writer !== 'connection') return null
  if (field === 'port' && protocol === 'web') return null
  if (field === 'url' && protocol !== 'web') return null
  if (field === 'display' && protocol !== 'vnc') return null
  // A web panel behind an SSH host has `via` too.
  if (field === 'via' && protocol !== 'vnc' && protocol !== 'web') return null
  if (Object.hasOwn(FORWARDS, field) && protocol !== 'web') return null
  if (field === 'domain' && protocol !== 'rdp') return null
  if (['core', 'serial_port', 'line', 'ready_lines'].includes(field) && protocol !== 'serial') return null
  if ((field === 'address' || field === 'port') && protocol === 'serial') return null
  if (emptied) return ''
  if (field === 'reached_from') return Array.isArray(v) && v.every((i) => i.length > 0 && !/[\u0000-\u001f\u007f-\u009f]/.test(i)) ? v : null
  const text = scalarText(v)
  if (text === null) return null
  switch (field) {
    case 'address': {
      const t = text.replace(/^\[+/, '').replace(/\]+$/, '')
      return validAddress(t) ? t : null
    }
    case 'port':
      return intOf(v, 1, 65535)
    case 'display':
      return intOf(v, 0, 59635)
    case 'url': {
      const reduced = reduceUrl(text)
      return reduced !== null && !findSecret(reduced) ? reduced : null
    }
    case 'product':
    case 'label':
      return oneLine(text, 100)
    case 'account':
      return validAccount(text) ? text : null
    case 'domain':
      return text.length > 0 && text.length <= 64 && /^[A-Za-z0-9._-]+$/.test(text) ? text : null
    case 'via': {
      const at = text.indexOf('@')
      if (at < 0) return null
      const { host, port } = splitHostPort(text.slice(at + 1))
      return validAccount(text.slice(0, at)) && validAddress(host) && port !== undefined ? text : null
    }
    case 'kubernetes':
    case 'aws_ssm':
    case 'gcp_iap':
    case 'azure_bastion':
      return FORWARDS[field]!(text) ? text : null
    case 'core':
      return oneLine(text, 300)
    case 'serial_port':
      return serialPort(text) ? text : null
    case 'line':
      return serialLine(text) ? text : null
    case 'retired':
    case 'ready_lines':
      return typeof v === 'boolean' ? v : text === 'true' ? true : text === 'false' ? false : null
    case 'last_used':
      return /^\d{4}-\d{2}-\d{2}$/.test(text) ? text : null
    default:
      return null
  }
}

const bindingName = (s: string): boolean => /^[a-z0-9-]{1,63}$/.test(s)

/**
 * A fact of a binding (protocol `k8s` or `cloud`), as the application checks it (`check_fact` in crates/kb/src/access.rs). Only
 * the core's own check writes the fields that only it can know; a collected fact of these protocols is that check's (the application
 * writes it under the collector `connection.<protocol>`). Only names, paths, reduced addresses and short words are taken: the value of
 * a field is cut to its shape, never to a part of a longer text, so half of a secret cannot get through.
 */
function checkBindingFact(field: string, v: FactValue, writer: AccessWriter): FactValue | null {
  const check = writer === 'connection' || writer === 'configuration'
  const asPerson = writer === 'person'
  if (field === 'retired' && !asPerson) return null
  if (field === 'label' && check) return null
  if (['server', 'identity', 'rights', 'client_version', 'state', 'verified_at', 'last_used'].includes(field) && !check) return null
  const t = scalarText(v)
  if (t === null) return null
  switch (field) {
    case 'core':
      return oneLine(t, 300)
    case 'config': {
      // Where the file is, never what is in it.
      const drive = t.charCodeAt(0) < 128 && t[1] === ':' && (t[2] === '\\' || t[2] === '/')
      return t.startsWith('/') || t.startsWith('~/') || t.startsWith('\\\\') || drive ? oneLine(t, 500) : null
    }
    case 'context':
    case 'profile':
    case 'label':
      return oneLine(t, field === 'label' ? 100 : 200)
    case 'server': {
      const reduced = reduceUrl(t)
      return reduced !== null && !findSecret(reduced) ? reduced : null
    }
    case 'region':
      return bindingName(t) ? t : null
    case 'identity': {
      let id = oneLine(t, 300)
      if (id === null) return null
      // `arn:aws:sts::<account>:assumed-role/<role>/<session>`: the session name changes with every login and may be a person's.
      if (id.startsWith('arn:')) id = id.split(':').slice(5).join(':')
      if (id.startsWith('assumed-role/')) id = `assumed-role/${id.slice('assumed-role/'.length).split('/')[0] ?? ''}`
      return id.length > 0 ? id : null
    }
    case 'rights': {
      const parts = t.split(';').map((p) => p.trim()).filter((p) => p.length > 0)
      const part = (p: string) => {
        const i = p.indexOf(':')
        const name = i < 0 ? '' : p.slice(0, i)
        const rest = i < 0 ? '' : p.slice(i + 1)
        return bindingName(name) && rest.trim().length > 0 && /^[A-Za-z0-9 ,\-_*/.]+$/.test(rest)
      }
      // Refused, not cut: half a list of rights would read as the whole of it.
      return (t === 'cluster-admin' || (parts.length > 0 && parts.every(part))) && Buffer.byteLength(t) <= MAX_RIGHTS_BYTES ? parts.join('; ') : null
    }
    case 'client_version':
      return t.length > 0 && t.length <= 64 && /^[A-Za-z0-9 .+\-_]+$/.test(t) ? t : null
    case 'state':
      return BINDING_STATES.includes(t) ? t : null
    case 'login':
      return LOGINS.includes(t) ? t : null
    case 'verified_at':
      return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/.test(t) ? t : null
    case 'last_used':
      return /^\d{4}-\d{2}-\d{2}$/.test(t) ? t : null
    case 'retired':
      return typeof v === 'boolean' ? v : t === 'true' ? true : t === 'false' ? false : null
    default:
      return null
  }
}

// ---- the view of a host's entries

export type SourceKind = 'person' | 'configuration' | 'connection' | 'agent'

/** One stored fact that may give a field of an entry. */
export interface AccessFactInput {
  key: string
  value: unknown
  kind: SourceKind
  /** When the fact was recorded or first read (the date shown). */
  at: Date
  /** The basis of an agent's or the person's fact; the command of a collected one. */
  basis: string | null
  confidence: string | null
  factId: string
  author: string | null
  /** Set for a collected fact a later complete run no longer found. */
  goneAt: Date | null
}

export interface AccessSource {
  field: string
  kind: SourceKind
  value: unknown
  date: string
  basis: string | null
  confidence: string | null
  fact_id: string
  author: string | null
  gone_at: string | null
}

export interface AccessEntry {
  protocol: string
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
  /** A web panel inside a Kubernetes cluster, on the cluster's record: `<namespace>/service|pod/<name>:<port>`. */
  kubernetes: string | null
  /** A web panel on a private AWS host, on the account's record: `<instance>[/<host>]:<port>`. */
  aws_ssm: string | null
  /** A web panel on a private Compute Engine instance, on the project's record: `<zone>/<instance>:<port>`. */
  gcp_iap: string | null
  /** A web panel on a private Azure VM, on the subscription's record: `<bastion group>/<bastion>/<VM group>/<VM>:<port>`. */
  azure_bastion: string | null
  /** A serial entry: the core whose computer has the port, the port by its stable name and the settings of the line. */
  core: string | null
  serial_port: string | null
  line: string | null
  /** A serial entry: whether the port signals "ready" when it opens; null means on. */
  ready_lines: boolean | null
  reached_from: string[]
  last_used: string | null
  retired: boolean
  sources: AccessSource[]
  /** The kind of the source that wins the identifying field. */
  winner: SourceKind | null
  conflict: boolean
  differs: Array<{ field: string; value: unknown; kind: SourceKind; date: string; basis: string | null }>
  outdated: { reason: 'gone'; since: string } | null
  needs_confirmation: boolean
  updated: string
  /** For the protocols `k8s` and `cloud` only: how one core reaches the record. */
  binding: AccessBinding | null
}

/** What only an entry of the protocols `k8s` and `cloud` has. For a reader of one system reduce `rights` with `rightsInScope`. */
export interface AccessBinding {
  core: string | null
  config: string | null
  context: string | null
  server: string | null
  profile: string | null
  region: string | null
  identity: string | null
  login: string | null
  rights: string | null
  client_version: string | null
  state: string | null
  verified_at: string | null
}

interface Candidate extends AccessFactInput {
  field: string
  rank: number
}

// The order of the design (3.4): the person, then a collected fact that was read, then one to be confirmed, then an agent's,
// and last what a collector no longer finds.
function rankOf(c: AccessFactInput): number {
  if (c.kind === 'person') return 0
  if (c.kind === 'agent') return 3
  if (c.goneAt) return 4
  return settled(c) ? 1 : 2
}

/** Whether the value may be used without asking the person: they wrote it, or a core read it. */
const settled = (c: AccessFactInput): boolean => c.kind === 'person' || (c.kind !== 'agent' && c.confidence === 'read')

const display = (value: unknown): string => (Array.isArray(value) ? value.join(', ') : value === true ? 'yes' : value === false ? 'no' : String(value ?? ''))
const iso = (d: Date) => d.toISOString()

/** The fields that do not say where an entry leads, as whom, or what it is. */
export const BOOKKEEPING_FIELDS = ['last_used', 'reached_from', 'retired', 'state', 'verified_at', 'rights', 'login', 'identity', 'client_version']

/** A URL as its origin (with the port written out) and its path, so that two ways to write one address are equal. */
function urlParts(url: string | null): { origin: string; path: string } | null {
  const reduced = url === null ? null : reduceUrl(url)
  if (reduced === null) return null
  const [scheme = '', rest = ''] = reduced.split('://')
  const slash = rest.indexOf('/')
  const { host, port } = splitHostPort(slash < 0 ? rest : rest.slice(0, slash))
  return { origin: `${scheme}://${host.replace(/\.+$/, '')}:${port ?? (scheme === 'https' ? 443 : 80)}`, path: slash < 0 ? '' : rest.slice(slash + 1) }
}

/**
 * Shows an entry that only connections made as the named one that a connection has used since: one panel, one entry (as
 * `fold_unnamed` of the application). A named one counts also when it is retired, or the panel would come back under its other id.
 */
function foldUnnamed(all: AccessEntry[]): AccessEntry[] {
  const unnamed = (e: AccessEntry) => !isBindingProtocol(e.protocol) && e.sources.every((s) => s.kind === 'connection')
  const named = all.filter((e) => !unnamed(e))
  const left = all.filter(unnamed).filter((u) => {
    const same = named.find((n) => {
      if (n.protocol !== u.protocol || ROUTE_FIELDS.some((f) => n[f as 'via'] !== u[f as 'via']) || !n.sources.some((s) => s.kind === 'connection')) return false
      if (u.protocol !== 'web') return u.port !== null && u.port === n.port && u.address !== null && u.address.toLowerCase() === n.address?.toLowerCase()
      // A web connection knows only the origin it was opened with, whatever page of it the named one is.
      const [a, b] = [urlParts(u.url), urlParts(n.url)]
      return a !== null && b !== null && a.origin === b.origin && (a.path === b.path || a.path === '')
    })
    if (!same) return true
    if (u.last_used !== null && (same.last_used === null || u.last_used > same.last_used)) same.last_used = u.last_used
    same.reached_from.push(...u.reached_from.filter((c) => !same.reached_from.includes(c)))
    return false
  })
  return [...left, ...named]
}

/** Groups the facts of one host into entries (retired ones dropped unless `includeRetired`). Facts that do not parse as access keys are ignored. */
export function groupAccess(facts: AccessFactInput[], includeRetired = false): AccessEntry[] {
  const byEntry = new Map<string, { protocol: string; id: string; cands: Candidate[] }>()
  for (const f of facts) {
    const parsed = parseAccessKey(f.key)
    if (!parsed) continue
    const slot = `${parsed.protocol}\u0000${parsed.id}`
    const entry = byEntry.get(slot) ?? { protocol: parsed.protocol, id: parsed.id, cands: [] }
    entry.cands.push({ ...f, field: parsed.field, rank: rankOf(f) })
    byEntry.set(slot, entry)
  }
  const out: AccessEntry[] = []
  for (const { protocol, id, cands } of byEntry.values()) {
    // Best first; of equal rank the newest.
    cands.sort((a, b) => a.rank - b.rank || b.at.getTime() - a.at.getTime())
    // What a use or a check adds to an entry says nothing of the way in by itself (as in the application's `group`).
    if (cands.every((c) => BOOKKEEPING_FIELDS.includes(c.field))) continue
    const winners = new Map<string, Candidate>()
    for (const c of cands) if (!winners.has(c.field)) winners.set(c.field, c)
    // A field the person emptied has a winner that says "no value".
    const valueOf = (f: string) => {
      const w = winners.get(f)
      return w && !isCleared(w.value) ? w : undefined
    }
    const text = (f: string) => (valueOf(f) ? display(valueOf(f)!.value) : null)
    const int = (f: string) => {
      const n = Number(valueOf(f)?.value)
      return valueOf(f) && Number.isFinite(n) ? n : null
    }
    const retired = winners.get('retired')?.value === true
    const differs: AccessEntry['differs'] = []
    for (const c of cands) {
      const w = winners.get(c.field)!
      // An emptied field is no disagreement.
      if (w !== c && display(w.value) !== display(c.value) && !isCleared(w.value) && !isCleared(c.value) && c.field !== 'reached_from' && c.field !== 'last_used') differs.push({ field: c.field, value: c.value, kind: c.kind, date: iso(c.at), basis: c.basis })
    }
    const goneSince = cands.reduce<Date | null>((m, c) => (c.goneAt && (!m || c.goneAt > m) ? c.goneAt : m), null)
    const liveConfiguration = cands.some((c) => c.kind === 'configuration' && !c.goneAt)
    const identifying = identifyingFields(protocol)
    const winnerField = identifying.find((f) => valueOf(f))
    const ready = valueOf('ready_lines')?.value
    const reached = winners.get('reached_from')?.value
    const sources: AccessSource[] = cands.map((c) => ({
      field: c.field, kind: c.kind, value: c.value, date: iso(c.at), basis: c.basis, confidence: c.confidence, fact_id: c.factId, author: c.author, gone_at: c.goneAt ? iso(c.goneAt) : null,
    }))
    const order = (f: string) => accessFields(protocol).indexOf(f)
    // The winner of each field first, in the order of the fields.
    sources.sort((a, b) => order(a.field) - order(b.field) || Number(winners.get(a.field)!.factId !== a.fact_id) - Number(winners.get(b.field)!.factId !== b.fact_id))
    out.push({
      protocol, id,
      address: text('address'), port: int('port'), display: int('display'), url: text('url'), product: text('product'), label: text('label'), account: text('account'),
      domain: text('domain'), via: text('via'), kubernetes: text('kubernetes'), aws_ssm: text('aws_ssm'), gcp_iap: text('gcp_iap'), azure_bastion: text('azure_bastion'), core: protocol === 'serial' ? text('core') : null, serial_port: text('serial_port'), line: text('line'), ready_lines: typeof ready === 'boolean' ? ready : null, reached_from: Array.isArray(reached) ? [...(reached as string[])] : [], last_used: text('last_used'), retired,
      sources, winner: winnerField ? winners.get(winnerField)!.kind : null, conflict: differs.length > 0, differs,
      outdated: goneSince && !liveConfiguration ? { reason: 'gone', since: iso(goneSince) } : null,
      needs_confirmation: [...identifying, ...ROUTE_FIELDS].some((f) => !UNCONFIRMABLE_FIELDS.includes(f) && valueOf(f) !== undefined && !settled(valueOf(f)!)),
      updated: iso(new Date(Math.max(...cands.map((c) => c.at.getTime())))),
      binding: isBindingProtocol(protocol)
        ? { core: text('core'), config: text('config'), context: text('context'), server: text('server'), profile: text('profile'), region: text('region'), identity: text('identity'), login: text('login'), rights: text('rights'), client_version: text('client_version'), state: text('state'), verified_at: text('verified_at') }
        : null,
    })
  }
  const shown = foldUnnamed(out).filter((e) => includeRetired || !e.retired)
  const known = (p: string) => {
    const i = (ACCESS_PROTOCOLS as readonly string[]).indexOf(p)
    return i < 0 ? ACCESS_PROTOCOLS.length : i
  }
  const byBytes = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)
  // By protocol (the known ones first), what is current before what is outdated, then by id.
  shown.sort((a, b) => known(a.protocol) - known(b.protocol) || byBytes(a.protocol, b.protocol) || Number(!!a.outdated) - Number(!!b.outdated) || Number(a.retired) - Number(b.retired) || byBytes(a.id, b.id))
  return shown
}
