// The system dialogs for choosing files (tauri-plugin-dialog; the capability `dialogs` grants them to the main window).
// The dialog is native: the page gets paths, never file contents. A dialog the person cancels answers an empty list or
// `null`; an error of the plugin is thrown as it is.
import { open, save } from '@tauri-apps/plugin-dialog'

/** Asks the person for one or more files to send; the list is empty when the dialog was cancelled. */
export async function pickFiles(): Promise<string[]> {
  const picked = await open({ multiple: true, directory: false })
  return picked ?? []
}

/** Asks the person where to save a file, offering `suggested` (a file name or a path); `null` when cancelled. */
export async function pickSavePath(suggested?: string): Promise<string | null> {
  return save(suggested ? { defaultPath: suggested } : {})
}
