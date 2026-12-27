// The views of the knowledge-base section, and the addresses of its records. The identifier of a document holds a
// colon (`system:<uuid>`, `host:<uuid>`, `area:<id>`): it travels percent-encoded, in the page's address and in the API's.
import type { AccessEntry, Fact, Named, RegistryHost, RegistryRow } from './api-types'

/** Where an access entry leads, as one line: a panel's address; the port and line of a serial console; otherwise `address:port`, or `address display :N` for a VNC display. Null when the entry names none (the host's recorded address is used). */
export function accessTarget(entry: Pick<AccessEntry, 'address' | 'port' | 'display' | 'url' | 'serial_port' | 'line'>): string | null {
  if (entry.url) return entry.url
  if (entry.serial_port) return [entry.serial_port, entry.line].filter(Boolean).join(' ')
  const address = entry.address ?? ''
  const where = entry.port != null ? `:${entry.port}` : entry.display != null ? ` :${entry.display}` : ''
  return `${address}${where}`.trim() || null
}

/**
 * The forward a web panel is reached through, as the words of its line (`knowledge.access.route.<kind>`, `.remote.<what>`); the
 * window's words for a recorded way (partnerit-app/ui/src/web-ways.ts `entryTunnel` and `remoteText`). The entry does not name the
 * context, profile or project: that is the binding of the core that connects. Null when the entry has no forward.
 */
export function accessRoute(entry: Pick<AccessEntry, 'kubernetes' | 'aws_ssm' | 'gcp_iap' | 'azure_bastion'>): { kind: 'kubernetes' | 'aws_ssm' | 'gcp_iap' | 'azure_bastion'; what: string; params: Record<string, string> } | null {
  const kind = (['kubernetes', 'aws_ssm', 'gcp_iap', 'azure_bastion'] as const).find((one) => entry[one])
  if (!kind) return null
  const value = entry[kind]!
  const at = value.lastIndexOf(':')
  const parts = value.slice(0, at).split('/')
  const port = value.slice(at + 1)
  const [a = '', b = '', , d = ''] = parts
  if (kind === 'kubernetes') return { kind, what: b === 'pod' ? 'pod' : 'service', params: { name: parts.slice(2).join('/'), namespace: a, port } }
  if (kind === 'aws_ssm') return b ? { kind, what: 'ssmHost', params: { instance: a, host: parts.slice(1).join('/'), port } } : { kind, what: 'ssm', params: { instance: a, port } }
  if (kind === 'gcp_iap') return { kind, what: 'iap', params: { instance: b, zone: a, port } }
  return { kind, what: 'bastion', params: { vm: d, bastion: b, port } }
}

/** What a connection goes through, as opposed to where it goes. */
const ROUTE_FIELDS = ['via', 'kubernetes', 'aws_ssm', 'gcp_iap', 'azure_bastion']
const ADDRESS_FIELDS = ['address', 'port', 'display', 'url', 'context', 'profile', 'config', 'region', 'core', 'serial_port', 'line']

/**
 * What of an entry waits for a person's confirmation: the way itself, or only the route it goes through (then the address is
 * confirmed, and the label says which part is not). The server gives one answer for both (`needs_confirmation`,
 * server/lib/models/access.ts); the source that counts for a field is the first one listed for it.
 */
export function waitsFor(entry: Pick<AccessEntry, 'needs_confirmation' | 'sources'>): 'entry' | 'route' | null {
  if (!entry.needs_confirmation) return null
  const waits = (field: string) => {
    const source = entry.sources.find((one) => one.field === field)
    return source !== undefined && (source.kind === 'agent' || (source.kind !== 'person' && source.confidence !== 'read'))
  }
  return ROUTE_FIELDS.some(waits) && !ADDRESS_FIELDS.some(waits) ? 'route' : 'entry'
}

export const KNOWLEDGE_VIEWS = [
  { to: '/knowledge', label: 'knowledge.systems' },
  { to: '/knowledge/records', label: 'knowledge.records.nav' },
  { to: '/knowledge/registry', label: 'knowledge.registry' },
  { to: '/knowledge/downloads', label: 'knowledge.downloads' },
] as const

export const systemPage = (id: string): string => `/knowledge/${segment(id)}`
export const documentPage = (id: string): string => `/knowledge/documents/${segment(id)}`
export const versionPage = (id: string, version: number): string => `/knowledge/documents/${segment(id)}/versions/${version}`

/** What a document describes, from its identifier: a system, a host or an area, and that thing's own identifier. */
export function documentSubject(id: string): { kind: 'system' | 'host' | 'area' | 'other'; id: string } {
  const at = id.indexOf(':')
  const kind = at === -1 ? '' : id.slice(0, at)
  return kind === 'system' || kind === 'host' || kind === 'area' ? { kind, id: id.slice(at + 1) } : { kind: 'other', id }
}

/**
 * Who wrote a note or a fact, from the author the server keeps: `<cli>:<conversation>` for an agent, `user:<account id>` for the
 * person whose device sent it, `relayed-by:<account id>` for the claim of a payload that names somebody else
 * (server/lib/models/access.ts). `name` is the program, or the whole text when it has no such shape.
 */
export function authorOf(author: string): { kind: 'agent' | 'person' | 'relayed'; name: string; conversation: string } {
  const [, name = author, rest = ''] = /^([a-z][a-z0-9-]*):(.*)$/s.exec(author) ?? []
  return name === 'user' ? { kind: 'person', name: '', conversation: '' } : name === 'relayed-by' ? { kind: 'relayed', name: '', conversation: '' } : { kind: 'agent', name, conversation: rest }
}

/** Who sent a value: a fact, or the agent's fact beside a collector's. */
export type Sent = Pick<Fact, 'other_reporter' | 'uploaded_by'>

/** The one person who sent all of these values, an agent's beside a collector's included, when that is not the first reporter of any, so that a list says it once; null otherwise. */
export function oneSender(facts: readonly (Sent & Pick<Fact, 'agent'>)[]): Named | null {
  const who = facts[0]?.uploaded_by ?? null
  return facts.length > 1 && facts.every((fact) => [fact, fact.agent ?? fact].every((sent) => sent.other_reporter && sent.uploaded_by?.id === who?.id)) ? who : null
}

/** A size in bytes as people read it; the exact number of bytes stays next to it where it matters. */
export function byteSize(bytes: number, format: (value: number) => string): string {
  if (bytes < 1024) return `${format(bytes)} B`
  if (bytes < 1024 * 1024) return `${format(Math.round((bytes / 1024) * 10) / 10)} KiB`
  return `${format(Math.round((bytes / (1024 * 1024)) * 10) / 10)} MiB`
}

/** One other system a host of a registry row is in: the same host record (`other_host_id` null), or another station's
 *  record of the same machine. Information, not a collision (owner's decision, 2026-12-10). */
export interface AlsoIn {
  system_id: string
  other_host_id: string | null
}

/** The other systems of a host of a registry row: its own record's other placements first, then the systems other
 *  records of the same machine are placed in (`shared`). Each system once per record. */
export function alsoIn(row: Pick<RegistryRow, 'system_id' | 'shared'>, host: { host_id: string; system_ids?: string[] }): AlsoIn[] {
  const out: AlsoIn[] = (host.system_ids ?? []).filter((id) => id !== row.system_id).map((id) => ({ system_id: id, other_host_id: null }))
  for (const s of row.shared ?? []) {
    if (s.host_id !== host.host_id || out.some((o) => o.system_id === s.other_system_id && o.other_host_id === s.other_host_id)) continue
    out.push({ system_id: s.other_system_id, other_host_id: s.other_host_id })
  }
  return out
}
