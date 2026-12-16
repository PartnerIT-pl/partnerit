// The dialogs the Systems view opens on what it lists. One at a time; KbView.vue shows it. Kept apart from the view, so
// that a row, a page and an empty state open the same dialog without passing events through each other.
import { reactive } from 'vue'
import type { HostRow, SystemRow } from './kb-api'

export type KbDialog =
  /** A system to add (`system` null) or to edit. */
  | { kind: 'system-form'; system: SystemRow | null }
  /** A host to add (`host` null; `systemId`: the system it is added from) or to edit. */
  | { kind: 'host-form'; host: HostRow | null; systemId: string | null }
  | { kind: 'system-delete'; system: SystemRow }
  | { kind: 'host-delete'; host: HostRow }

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
