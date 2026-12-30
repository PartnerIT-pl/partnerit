// The dialogs the Systems view opens on what it lists. One at a time; KbView.vue shows it. Kept apart from the view, so
// that a row, a page and an empty state open the same dialog without passing events through each other.
import { reactive } from 'vue'
import type { HostRow, SystemHead, SystemRow } from './kb-api'
import type { PlacementView, TargetRow } from './targets-api'

export type KbDialog =
  /** A system to add (`system` null) or to edit. */
  | { kind: 'system-form'; system: SystemRow | null }
  /** A host to add (`host` null; `systemId`: the system it is added from) or to edit. */
  | { kind: 'host-form'; host: HostRow | null; systemId: string | null }
  | { kind: 'system-delete'; system: SystemRow }
  | { kind: 'host-delete'; host: HostRow }
  /** A host reached at several addresses, one of which is another machine. */
  | { kind: 'address-split'; host: HostRow }
  /** The host's record to merge with another one of the same machine. */
  | { kind: 'host-merge'; host: HostRow }
  /** Hosts of the system `from` to move to another one, with their notes and issues. */
  | { kind: 'host-move'; hosts: HostRow[]; from: string }
  /** A context or a profile to link (`system`: the one it is added from; `context`: a linked one whose cluster is not certain). */
  | { kind: 'target-link'; system: Pick<SystemHead, 'id' | 'name'> | null; context: { context: string; config: string } | null }
  /** A cluster or an account to put in a system (`placement` null), or the part of it that belongs to one to change. */
  | { kind: 'target-place'; target: TargetRow; placement: PlacementView | null }
  | { kind: 'target-delete'; target: TargetRow }
  /** A system, or a host, cluster or account without a system, to move to another workspace. */
  | { kind: 'workspace-move'; system?: SystemRow; host?: HostRow }

export const kbDialogs = reactive({
  /** A new number for every opening: the dialog is keyed by it. */
  key: 0,
  open: null as KbDialog | null,
})

export function openKbDialog(dialog: KbDialog): void {
  kbDialogs.key++
  kbDialogs.open = dialog
}

export function closeKbDialog(): void {
  kbDialogs.open = null
}
