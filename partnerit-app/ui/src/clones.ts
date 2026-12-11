// Clones (job-7t6, owner's decision 2026-12-11): hosts that share an SSH host key or an RDP certificate with another
// host under a different machine name, usually copies of one disk image. A clone stays a separate host; the Systems
// view marks it with an icon and says which hosts share which key. This module turns a host's `duplicate_of` into the
// clauses the view shows: one per set of shared kinds ("the SSH host key is the same as on web02 and web03"), so a
// host that shares its SSH key with one host and its RDP certificate with another says both precisely.
import type { DuplicateRow } from './kb-api'
import { shortId } from './kb-text'

export type CloneClause = 'ssh' | 'rdp' | 'both'

export interface CloneGroup {
  /** Which message names the shared keys: `kb.clones.<clause>`. */
  clause: CloneClause
  hosts: { id: string; name: string }[]
}

const clauseOf = (kinds: DuplicateRow['kinds']): CloneClause | null => {
  const ssh = kinds.includes('ssh-host-key')
  const rdp = kinds.includes('rdp-certificate')
  return ssh && rdp ? 'both' : ssh ? 'ssh' : rdp ? 'rdp' : null
}

/** The other hosts grouped by the keys they share with this one, in the order SSH, RDP, both; names as the data gives them. */
export function cloneGroups(dups: DuplicateRow[] | undefined): CloneGroup[] {
  const groups = new Map<CloneClause, CloneGroup>()
  for (const d of dups ?? []) {
    const clause = clauseOf(d.kinds)
    if (!clause) continue
    const g = groups.get(clause) ?? groups.set(clause, { clause, hosts: [] }).get(clause)!
    g.hosts.push({ id: d.host_id, name: d.machine_name ?? shortId(d.host_id) })
  }
  return (['ssh', 'rdp', 'both'] as const).flatMap((c) => groups.get(c) ?? [])
}

/** The names as one list in the language of the interface ("web02, web03 and web04"). */
export function listNames(locale: string, names: string[]): string {
  try {
    return new Intl.ListFormat(locale, { type: 'conjunction' }).format(names)
  } catch {
    return names.join(', ')
  }
}

/** The parts of such a list, so that each name can be a control of its own and the words between stay text. */
export function listParts(locale: string, names: string[]): { type: 'element' | 'literal'; value: string; index: number }[] {
  let i = 0
  try {
    return new Intl.ListFormat(locale, { type: 'conjunction' }).formatToParts(names).map((p) => ({ type: p.type, value: p.value, index: p.type === 'element' ? i++ : -1 }))
  } catch {
    return names.flatMap((n, k) => [...(k ? [{ type: 'literal' as const, value: ', ', index: -1 }] : []), { type: 'element' as const, value: n, index: k }])
  }
}
