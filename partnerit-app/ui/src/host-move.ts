// Moving hosts from one system to another in one step (crates/services/src/host_move.rs): their notes and the issues that
// are about them go along; the preview says what moves and what stays before anything changes. The dialog is HostMove.vue.
import { invoke } from '@tauri-apps/api/core'
import type { SystemHead } from './kb-api'

export interface MoveTo {
  to?: string
  new?: { name: string; prefix: string; workspace: string | null }
}
export interface MoveAsk extends MoveTo {
  hostIds: string[]
  from: string
}
export interface MoveIssue {
  id: string
  title: string
  status: string
  new_id: string | null
  /** The hosts (short identifiers) that keep an issue where it is. */
  staying_hosts: string[]
}
export interface MoveAgent {
  terminal: string
  cli: string
}
export interface HostMovePreview {
  from: SystemHead
  to_name: string
  to_prefix: string
  to_id: string | null
  to_exists: boolean
  hosts: { host_id: string; short_id: string; name: string | null; notes: number; other_systems: string[] }[]
  notes: number
  issues_moving: MoveIssue[]
  issues_staying: MoveIssue[]
  links_cut: [string, string][]
  agents_losing_access: MoveAgent[]
  agents_gaining_access: MoveAgent[]
  /** `host_not_in_system`, `same_system`, `prefix_used`, `prefix_unavailable`, `id_taken`. */
  problems: string[]
  prefix_used_by: string | null
  can_move: boolean
}
export interface HostMoved {
  moved: { hosts: number; notes: number; issues: { old: string; new: string }[] }
  to: SystemHead
  created: boolean
  document_error: string | null
}

export const previewMove = (ask: MoveAsk) => invoke<HostMovePreview>('host_move_preview', { ...ask })
/** Errors: `host_move_refused` (`data.problems`), `registry_prefix_taken`, `host_move_failed` (`data.unfinished`: the core
 *  completes the move when it starts next), and those of the registry. */
export const moveHosts = (ask: MoveAsk) => invoke<HostMoved>('host_move', { ...ask })
