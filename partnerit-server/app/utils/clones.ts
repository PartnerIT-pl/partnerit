// Clones (job-7t6, owner's decision 2026-12-11): host records that share an SSH host key or an RDP certificate with a
// record of a different machine name, usually copies of one disk image. A clone stays a separate host; the registry
// list and the system page mark it next to its name and say, in words, which hosts share which key. A record the
// reader may not read comes as `{hidden: true}`: it is counted ("and 1 other host"), never named.
import type { DuplicateOf } from './api-types'

export type CloneClause = 'ssh' | 'rdp' | 'both'

export interface CloneGroup {
  /** Which message names the shared keys: `knowledge.clones.<clause>`. */
  clause: CloneClause
  /** The readable hosts, in the server's order (by name). */
  hosts: { id: string; name: string }[]
  /** The hosts the reader may not see. */
  hidden: number
}

function clauseOf(kinds: string[]): CloneClause | null {
  const ssh = kinds.includes('ssh-host-key')
  const rdp = kinds.includes('rdp-certificate')
  return ssh && rdp ? 'both' : ssh ? 'ssh' : rdp ? 'rdp' : null
}

/** The other hosts grouped by the keys they share with this one, in the order SSH, RDP, both. */
export function cloneGroups(dups: DuplicateOf[] | null | undefined): CloneGroup[] {
  const groups = new Map<CloneClause, CloneGroup>()
  for (const d of dups ?? []) {
    const clause = clauseOf(d.kinds)
    if (!clause) continue
    const g = groups.get(clause) ?? groups.set(clause, { clause, hosts: [], hidden: 0 }).get(clause)!
    if ('hidden' in d) g.hidden++
    else g.hosts.push({ id: d.host_id, name: d.machine_name })
  }
  return (['ssh', 'rdp', 'both'] as const).flatMap((c) => groups.get(c) ?? [])
}

/** One list in the language of the page ("web02, web03 and 1 other host"). */
export function listOf(locale: string, items: string[]): string {
  try {
    return new Intl.ListFormat(locale, { type: 'conjunction' }).format(items)
  } catch {
    return items.join(', ')
  }
}
