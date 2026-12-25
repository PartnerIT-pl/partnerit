// Binds the update decisions (updates.ts) to the window's commands and the workspace (job-q59c). The status bar and
// the dialogs (the designer's) call these and supply what only the interface can do: the confirmation, showing a
// command for copying, opening the core wizard.

import { invoke } from '@tauri-apps/api/core'
import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import { api } from './api'
import {
  openCoreUpdate,
  prefill,
  PROGRESS_EVENT,
  startWindowUpdate,
  STATUS_EVENT,
  type CorePart,
  type CoreUpdateOutcome,
  type Started,
  type UpdatePlan,
  type UpdateProgress,
  type UpdateStatus,
  type WindowUpdateOutcome,
} from './updates'
import { openTabOn } from './workspace'

export const updatesApi = {
  /** The window's status (`check: 'not_asked'` until the person asks). */
  status: () => invoke<UpdateStatus>('update_status'),
  /** Asks GitHub for the newest release; only for a press of the person. */
  check: () => invoke<UpdateStatus>('update_check'),
  /** A core's status: its version, installation and the update that fits it. Asks a linked core how it is installed. */
  coreStatus: (core: string) => invoke<CorePart>('update_core_status', { onCore: core }),
  plan: () => invoke<UpdatePlan>('update_window_plan'),
  startWindow: () => invoke<Started>('update_window_start'),
  /** Restarts the window into the version that is installed already (`UpdateStatus.restart`). It answers, then the window
   *  waits for its local core when that is being replaced; `app-update-progress` says `restarting` just before it closes. */
  restartWindow: () => invoke<void>('update_window_restart'),
  startCore: (core: string) => invoke<Started>('update_core_start', { onCore: core }),
}

/** The status when a check starts and when it has answered, and when a restart is offered (the page reads `status()` first,
 *  then this). */
export const onUpdateStatus = (f: (s: UpdateStatus) => void): Promise<UnlistenFn> => listen<UpdateStatus>(STATUS_EVENT, (e) => f(e.payload))

/** The progress of a running update; `phase: 'failed'` ends it with a code, `restarting` just before the window closes. */
export const onUpdateProgress = (f: (p: UpdateProgress) => void): Promise<UnlistenFn> => listen<UpdateProgress>(PROGRESS_EVENT, (e) => f(e.payload))

/**
 * Opens a shell tab on `core` and types `command` into it once the shell's prompt is there, without Enter: the person
 * reads it and runs it; sudo asks in the tab. Resolves once typed.
 */
export async function openPrefilledTab(core: string, command: string): Promise<void> {
  let opened: (id: string) => void = () => {}
  let failed: (e: unknown) => void = () => {}
  const id = new Promise<string>((resolve, reject) => {
    opened = resolve
    failed = reject
  })
  // The tab's session calls the opener when the tab is drawn, with the terminal's size.
  const tab = openTabOn(core, async (cols, rows) => {
    try {
      const r = await invoke<{ id: string }>('terminal_open', { request: { cols, rows }, coreId: core })
      opened(r.id)
      return r
    } catch (e) {
      failed(e)
      throw e
    }
  })
  const terminal = await id
  await prefill(command, {
    onOutput: (seen) => {
      const d = tab.session.term.onWriteParsed(seen)
      return () => d.dispose()
    },
    type: (text) => api.input(terminal, text, core),
    setTimeout: (f, ms) => window.setTimeout(f, ms),
    clearTimeout: (t) => window.clearTimeout(t as number),
  })
}

/** What only the interface can do for an update. */
export interface UpdateUi {
  /** Shows the plan and asks (UpdatePlan: the versions, how, whether the local core stops, the cores that would stop
   *  matching); true: go. */
  confirm(plan: UpdatePlan): Promise<boolean>
  /** Shows a command for copying. */
  showCommand(command: string): void
  /** Opens the core wizard for that core's computer. */
  openWizard(core: string): void
}

/** The click on the window's version when an update exists. */
export function updateWindow(ui: Pick<UpdateUi, 'confirm' | 'showCommand'>): Promise<WindowUpdateOutcome> {
  return startWindowUpdate({ plan: updatesApi.plan, confirm: ui.confirm, start: updatesApi.startWindow, openPrefilledTab, showCommand: ui.showCommand })
}

/** The click on a core's version: its update tab, its command, the local core's package update, the wizard or the
 *  release page. `part` is its `coreStatus`. */
export async function openCoreUpdateTab(part: CorePart, ui: Pick<UpdateUi, 'showCommand' | 'openWizard'>, releasePage: string): Promise<CoreUpdateOutcome> {
  return openCoreUpdate(part, {
    start: updatesApi.startCore,
    openPrefilledTab,
    showCommand: ui.showCommand,
    openWizard: ui.openWizard,
    openReleasePage: () => void invoke('open_in_system_browser', { url: releasePage }).catch(() => {}),
  })
}
