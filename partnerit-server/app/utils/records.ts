// Kubernetes clusters and cloud accounts (the records of the registry whose kind is not `host`): what the pages share about them.
// A record is placed in systems, each with a part of it (its scope: namespaces of a cluster, regions and tags of an account).
import type { AccessEntry, HostRow, RecordKind, RecordScope } from './api-types'
import type { IconName } from './icons'

export const RECORD_KINDS = ['cluster', 'cloud_account'] as const
export const PROVIDERS = ['aws', 'azure', 'gcp'] as const

export const recordPage = (id: string): string => `/knowledge/records/${segment(id)}`
/** The page of a system with the block open that shows what is known of one record in it. */
export const contentsLink = (system: string, record: string) => ({ path: systemPage(system), query: { record }, hash: '#system-contents' })
export const recordIcon = (kind: string | null | undefined): IconName => (kind === 'cloud_account' ? 'cloud' : 'cluster')

/** Whether a record is a cluster or an account. An answer of an older server has no kind: a machine. */
export const isTarget = (record: { kind?: RecordKind | null }): boolean => record.kind === 'cluster' || record.kind === 'cloud_account'

/** The label of a cluster or an account: the name a person gave it, else the one it was recorded with. */
export const recordLabel = (record: Pick<HostRow, 'host_id' | 'machine_name' | 'given_name'>): string => record.given_name ?? record.machine_name ?? record.host_id

export const isWhole = (scope: RecordScope | null | undefined): boolean => !scope || (!scope.namespaces.length && !scope.regions.length && !scope.resource_groups?.length && !Object.keys(scope.tags).length)

/** A core as an access entry names it, `ops@jump-01 (core-0000)`, without the identifier of its installation. */
export const coreName = (core: string): string => core.replace(/ \(core-[A-Za-z0-9-]+\)$/, '')

/** `shop: edit; cluster: none` as pairs; a word without a namespace (`cluster-admin`) has a null one. */
export function rightsOf(rights: string): Array<{ where: string | null; what: string }> {
  return rights.split(';').map((part) => part.trim()).filter(Boolean).map((part) => {
    const at = part.indexOf(':')
    return at < 0 ? { where: null, what: part } : { where: part.slice(0, at), what: part.slice(at + 1).trim() }
  })
}

/** Whether an access entry is the context or the profile of a core, not a way into a machine. */
export const isBinding = (entry: AccessEntry): boolean => Boolean(entry.binding)
