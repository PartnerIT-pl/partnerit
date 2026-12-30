// Merging two host records of one machine (crates/services/src/host_merge.rs; its top comment is the contract). The person
// merges any two after seeing what will happen (HostMerge.vue); an agent merges by itself what is proven or obvious, and the
// window is told of it. What the page does after a merge is in host-merge-follow.ts.
import { invoke } from '@tauri-apps/api/core'
import { ref } from 'vue'
import { mergeBook, type AbsorbedRow, type HostMergeInfo, type MergedView, type MergePair } from './host-merge-rules'
import type { HostRow } from './kb-api'

export const MERGED_EVENT = 'registry_hosts_merged'

export interface HostMerged {
  state: 'merged'
  host: HostRow
  absorbed: AbsorbedRow
  moved: { facts: number; agent_facts: number; notes: number }
  /** Null: they took too long. With null or `done: false` PartnerIT goes on by itself. */
  issues: { moved: number; failed: number; unread: number; done: boolean } | null
  /** English: what went wrong beside the merge, which stands. */
  problems: string[]
}

export const mergeApi = {
  /** Errors of both: `registry_unknown_host`, `registry_not_a_host`, `host_merge_same`. */
  info: (pair: MergePair) => invoke<HostMergeInfo>('host_merge_info', { ...pair }),
  /** Also `host_merge_changed`: the preview is not true any more, and nothing was merged. */
  merge: (pair: MergePair, state: string) => invoke<HostMerged>('host_merge', { ...pair, state }),
  /** The latest merges of this login by agents, oldest first. */
  observed: () => invoke<MergedView[]>('registry_hosts_merged'),
}

export const merges = mergeBook()
/** Grows with every merge taken in, for a component that keeps host identifiers of its own: it maps them with `merges.follow`. */
export const mergeCount = ref(0)
