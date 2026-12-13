// The system dialogs for choosing files (tauri-plugin-dialog; the capability `dialogs` grants them to the main window).
// The dialog is native: the page gets paths, never file contents. A dialog the person cancels answers an empty list or
// `null`; an error of the plugin is thrown as it is.
import { open, save } from '@tauri-apps/plugin-dialog'

/**
 * Asks the person for one or more files to send (`title`: the dialog's title; `multiple: false` lets the dialog choose
 * one file only); the list is empty when the dialog was cancelled.
 */
export async function pickFiles(title?: string, multiple = true): Promise<string[]> {
  const options = { directory: false, ...(title ? { title } : {}) }
  if (!multiple) {
    const one = await open({ ...options, multiple: false })
    return one ? [one] : []
  }
  return (await open({ ...options, multiple: true })) ?? []
}

/**
 * Asks the person where to save a file, offering `suggested` (a file name or a path); `null` when cancelled. The
 * system's dialog asks before it lets the person choose a file that is already there (GTK, the desktop portal, Windows
 * and macOS all do), so the path it answers may be written over.
 */
export async function pickSavePath(suggested?: string, title?: string): Promise<string | null> {
  return save({ ...(suggested ? { defaultPath: suggested } : {}), ...(title ? { title } : {}) })
}
