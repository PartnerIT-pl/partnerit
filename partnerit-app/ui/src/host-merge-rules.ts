// The rules of merging two host records in the window (host-merge.ts), without the page: which record is offered first, which
// way round the preview starts, what counts as a serious doubt, and where an absorbed record's identifier leads.
// Checked by scripts/check-host-merge.mjs.
import type { HostRow, SystemHead } from './kb-api'

export interface MergePair {
  /** The record that stays. */
  keep: string
  /** The record that disappears. */
  absorb: string
}

export type MergeDifference =
  | { code: 'machine_names'; keep: string; absorb: string }
  | { code: 'keys'; kind: 'ssh-host-key' | 'rdp-certificate'; algorithm: string; keep: string[]; absorb: string[] }
  | { code: 'given_names'; keep: string; absorb: string }
  | { code: 'workspaces'; keep: string[]; absorb: string[] }

export interface HostMergeInfo {
  keep: HostRow
  absorb: HostRow
  /** `issues` is null when an issue database could not be read: that is not zero. */
  moves: { facts: number; notes: number; ways_in: number; issues: number | null; systems: SystemHead[]; addresses: string[]; keys: number }
  differences: MergeDifference[]
  proven: boolean
  suggest_swap: boolean
  sessions: { kind: string; name: string; record: 'keep' | 'absorb' }[]
  /** Given back to `host_merge`. */
  state: string
}

export interface AbsorbedRow {
  host_id: string
  short_id: string
  label: string
}

/** The event `registry_hosts_merged`, and a row of the command of that name. `how` is the agent's own text: data. */
export interface MergedView {
  kept: HostRow
  absorbed: AbsorbedRow
  by: 'person' | 'agent' | 'partnerit'
  agent: string | null
  how: string | null
}

export const swapped = (p: MergePair): MergePair => ({ keep: p.absorb, absorb: p.keep })

/** The pair to read instead of the one just read: the usual way round is taken once, when the other record has just been
 *  chosen. Afterwards the direction is the person's. */
export const usualWay = (p: MergePair, info: Pick<HostMergeInfo, 'suggest_swap'>, justChosen: boolean): MergePair | null => (justChosen && info.suggest_swap ? swapped(p) : null)

/** Why this way round: the core suggested it, or the person turned it against the suggestion. */
export const directionNote = (info: Pick<HostMergeInfo, 'suggest_swap'>, turned: boolean): 'usual' | 'unusual' | null => (info.suggest_swap ? 'unusual' : turned ? 'usual' : null)

type KeyDifference = Extract<MergeDifference, { code: 'keys' }>
export interface Doubts {
  /** Two machines, or one that was renamed or reinstalled. */
  names: Extract<MergeDifference, { code: 'machine_names' }> | null
  /** By kind: every algorithm of it that both have, with nothing in common. */
  keys: { kind: KeyDifference['kind']; rows: KeyDifference[] }[]
  /** What a merge decides, and no reason to think of two machines. */
  minor: Exclude<MergeDifference, { code: 'machine_names' } | KeyDifference>[]
}
export function doubtsOf(differences: MergeDifference[]): Doubts {
  const out: Doubts = { names: null, keys: [], minor: [] }
  for (const d of differences) {
    if (d.code === 'machine_names') out.names = d
    else if (d.code === 'keys') {
      const same = out.keys.find((k) => k.kind === d.kind)
      if (same) same.rows.push(d)
      else out.keys.push({ kind: d.kind, rows: [d] })
    } else out.minor.push(d)
  }
  return out
}
export const seriousDoubts = (d: Doubts): boolean => Boolean(d.names || d.keys.length)
/** The person says that it is one machine only when something speaks against it and nothing proves it. */
export const mustConfirm = (info: Pick<HostMergeInfo, 'differences' | 'proven'>): boolean => !info.proven && seriousDoubts(doubtsOf(info.differences))

/** What the absorbed record's workspace means afterwards: its systems move with it, so their agents see the kept host; a
 *  workspace that it has only itself is taken over only by a host that has neither a system nor a workspace. */
export const workspaceStays = (info: Pick<HostMergeInfo, 'keep' | 'absorb'>): boolean => info.absorb.system_ids.length > 0 || !(info.keep.system_ids.length || info.keep.workspaces?.length)

/** The names of two records in one sentence: two that read the same get their short identifiers. */
export const twoNames = (keep: { name: string; short: string }, absorb: { name: string; short: string }): { keep: string; absorb: string } =>
  keep.name === absorb.name ? { keep: `${keep.name} (${keep.short})`, absorb: `${absorb.name} (${absorb.short})` } : { keep: keep.name, absorb: absorb.name }

// ---- which records come first

/** The host part of an address with a port (`web01:22`, `[2001:db8::1]:22`). */
const hostPart = (address: string): string => (/^\[(.+)\]/.exec(address)?.[1] ?? address.replace(/:\d+$/, '')).toLowerCase()
const isIp = (h: string) => h.includes(':') || /^\d+(\.\d+){3}$/.test(h)
/** The first label of every name the record is known by. */
const shortNames = (h: HostRow): string[] =>
  [h.machine_name, h.given_name, ...h.addresses.map(hostPart)].flatMap((n) => (n && !isIp(n) ? [n.toLowerCase().split('.')[0]!] : []))

export type Likeness = 'key' | 'address' | 'name'
/** What speaks for one machine in what the lists already hold; the preview says the rest. */
export function likeness(host: HostRow, other: HostRow): Likeness | null {
  if (host.duplicate_of.some((d) => d.host_id === other.host_id)) return 'key'
  const at = host.addresses.map(hostPart)
  if (other.addresses.some((a) => at.includes(hostPart(a)))) return 'address'
  const names = shortNames(host)
  return shortNames(other).some((n) => names.includes(n)) ? 'name' : null
}
const RANK: Record<Likeness, number> = { address: 0, name: 1, key: 2 }
/** The other records in their order, the likely ones first. A shared key comes last of these: the lists show it only for
 *  records whose machine names differ, which are clones more often than one machine. */
export function candidates(host: HostRow, others: HostRow[]): { host: HostRow; why: Likeness | null }[] {
  const rows = others.filter((h) => h.host_id !== host.host_id).map((h) => ({ host: h, why: likeness(host, h) }))
  const rank = (w: Likeness | null) => (w ? RANK[w] : 3)
  return rows.sort((a, b) => rank(a.why) - rank(b.why))
}

// ---- after a merge

/** Which record went into which: the absorbed identifier to the kept one. */
export type Merges = Record<string, string>

/** The record that has this one's knowledge now, through any number of merges; the identifier itself when it was not absorbed. */
export function keptOf(into: Merges, id: string): string {
  let at = id
  for (let n = Object.keys(into).length; n > 0 && into[at]; n--) at = into[at]!
  return at
}

/** The merges in records of the audit log, newest first as the log is read. */
export function mergesOf(records: { data?: Record<string, unknown> | null }[]): Merges {
  const into: Merges = {}
  for (const { data } of [...records].reverse()) {
    const [kept, absorbed] = [data?.kept, data?.absorbed]
    if (typeof kept === 'string' && typeof absorbed === 'string' && !into[absorbed] && keptOf(into, kept) !== absorbed) into[absorbed] = kept
  }
  return into
}

/** These identifiers and every other one of the same host, before and after its merges. */
export function sameHost(into: Merges, ids: string[]): string[] {
  const now = new Set(ids.map((id) => keptOf(into, id)))
  return [...new Set([...ids, ...now, ...Object.keys(into).filter((id) => now.has(keptOf(into, id)))])]
}

/** What the page knows of the merges of this login. */
export function mergeBook() {
  let into: Merges = {}
  const follow = (id: string): string => keptOf(into, id)
  return {
    follow,
    absorbed: (id: string): boolean => Boolean(into[id]),
    /** Takes in a merge the page was told of, by the event or by the reading after a gap. False for one it has already. */
    take(view: MergedView): boolean {
      if (into[view.absorbed.host_id] || follow(view.kept.host_id) === view.absorbed.host_id) return false
      into[view.absorbed.host_id] = view.kept.host_id
      return true
    },
    reset: () => void (into = {}),
  }
}

/** The dialogs about one host that can be open during a merge (`connectUi` of access.ts). */
export interface HostDialogs {
  connect: { hostId: string } | null
  entry: { hostId: string } | null
  ask: { hostId: string } | null
}

/**
 * The record `from` was merged into `to`: the dialog that connects and the one that asks an agent go on with the kept host. The
 * one that adds or edits a way in stays with the absorbed record: what the person typed is their word about that one, and saved
 * for the kept host it would confirm an address there that perhaps only the agent of the merge says is its. True when a dialog
 * went on.
 */
export function followDialogs(open: HostDialogs, from: string, to: string): boolean {
  const moved = [open.connect, open.ask].filter((d) => d?.hostId === from)
  for (const d of moved) d!.hostId = to
  return moved.length > 0
}

/** The person merges with the preview in front of them; only an agent's merge is news. */
export const isNews = (view: Pick<MergedView, 'by'>): boolean => view.by === 'agent'
