// Files between this computer and a core's web sessions (src-tauri/src/files.rs): the kept downloads of each web
// session, saving one to this computer, sending files of this computer to a page's file chooser, and the progress of
// every transfer (the event `file-transfer`). Only names, sizes, counts and the paths the person typed are kept here;
// the content of a file never reaches the page.
//
// A transfer is named by the page (`transfer`, unique on the page) and keyed by its core (`itemKey(core, transfer)`):
// two cores may each run a transfer of the same name. Its state comes from two places: the command's own answer (the
// end, with the refusal's data, such as the size limit) and the event (the progress while it runs). The command's
// answer wins, since it carries the data the refusal's text names.
import { reactive } from 'vue'
import { api, asApiError, listenCore, type ApiError, type FileTransfer, type WebDownload, type WebDownloadReady } from './api'
import { itemKey } from './cores'

export interface Transfer {
  core: string | null
  transfer: string
  direction: 'put' | 'get'
  name: string
  /** 0 until known (a download's size is said by the core). */
  size: number
  sent: number
  state: FileTransfer['state']
  /** Why it failed, with the refusal's data (from the command's answer, else the event's code alone). */
  error: ApiError | null
}

/** Where a kept download was last saved to, and the transfer that did it. */
export interface Saving {
  transfer: string
  dest: string
}

export const files = reactive({
  /** Every transfer of this page, by `itemKey(core, transfer)`. */
  transfers: {} as Record<string, Transfer>,
  /** The kept downloads of each web session, by `itemKey(core, session)`, oldest first. */
  downloads: {} as Record<string, WebDownload[]>,
  /** The last saving of each kept download, by `itemKey(core, session + '/' + id)`. */
  saving: {} as Record<string, Saving>,
  /** The downloads the person put out of sight in the page's tab (saved ones), by the same key. */
  hidden: [] as string[],
})

/** The folder the person saved to last (with its trailing separator): the next save dialog starts there. */
export const lastFolder = { value: '' }

let counter = 0
/** A transfer name no other transfer of this page has. */
export const newTransfer = (direction: 'put' | 'get') => `${direction}-${Date.now().toString(36)}-${++counter}`

export const transferKey = (core: string | null | undefined, transfer: string) => itemKey(core ?? undefined, transfer)
export const downloadKey = (core: string | null | undefined, session: string, id: string) => itemKey(core ?? undefined, `${session}/${id}`)
const sessionKey = (core: string | null | undefined, session: string) => itemKey(core ?? undefined, session)

/** The transfer of this name, if the page knows it. */
export const transferOf = (core: string | null | undefined, transfer: string): Transfer | undefined => files.transfers[transferKey(core, transfer)]

/** The kept downloads of a web session. */
export const downloadsOf = (core: string | null | undefined, session: string): WebDownload[] => files.downloads[sessionKey(core, session)] ?? []

/** The share of a transfer that is done, 0 to 1; null while its size is not known. */
export function doneShare(t: Transfer): number | null {
  if (t.state === 'done') return 1
  return t.size > 0 ? Math.min(1, t.sent / t.size) : null
}

function addDownload(core: string | null, session: string, d: WebDownload): void {
  const key = sessionKey(core, session)
  const list = files.downloads[key] ?? []
  if (list.some((x) => x.id === d.id)) return
  files.downloads[key] = [...list, { id: d.id, name: d.name, size: d.size }]
}

/** Subscribes to the progress of transfers and to the kept downloads that finish. */
export async function initFiles(): Promise<void> {
  await listenCore<FileTransfer>('file-transfer', (p, core) => {
    const key = transferKey(core, p.transfer)
    const known = files.transfers[key]
    // The command's own end came first: it is kept (it carries the refusal's data).
    if (known && known.state !== 'running') return
    files.transfers[key] = {
      core,
      transfer: p.transfer,
      direction: p.direction,
      name: p.name,
      size: p.size || known?.size || 0,
      sent: p.sent,
      state: p.state,
      error: p.state === 'failed' ? { code: p.code ?? 'unknown', data: {} } : null,
    }
  })
  await listenCore<WebDownloadReady>('web-download', (d, core) => addDownload(core, d.session, d))
}

/** Reads the kept downloads of a web session (when its tab opens); a failed reading keeps what the page has. */
export async function readDownloads(session: string, core: string | null): Promise<void> {
  try {
    for (const d of await api.webDownloads(session, core)) addDownload(core, session, d)
  } catch {
    // The session ended, or the core does not answer now: the event `web-download` brings later ones.
  }
}

function begin(core: string | null, transfer: string, direction: 'put' | 'get', name: string, size: number): void {
  files.transfers[transferKey(core, transfer)] = { core, transfer, direction, name, size, sent: 0, state: 'running', error: null }
}

function finish(core: string | null, transfer: string, ok: { size: number } | null, error: ApiError | null): void {
  const key = transferKey(core, transfer)
  const t = files.transfers[key]
  if (!t) return
  if (ok) files.transfers[key] = { ...t, state: 'done', size: ok.size || t.size, sent: ok.size || t.size, error: null }
  else files.transfers[key] = { ...t, state: error?.code === 'cancelled' ? 'cancelled' : 'failed', error }
}

/**
 * Saves the kept download `d` of web session `session` to the file `dest` of this computer. The progress and the end
 * are in `files.transfers` under the returned name; the saving is remembered for the download.
 */
export function saveDownload(core: string | null, session: string, d: WebDownload, dest: string, overwrite = false): string {
  const transfer = newTransfer('get')
  begin(core, transfer, 'get', d.name, d.size)
  files.saving[downloadKey(core, session, d.id)] = { transfer, dest }
  const cut = Math.max(dest.lastIndexOf('/'), dest.lastIndexOf('\\'))
  if (cut >= 0) lastFolder.value = dest.slice(0, cut + 1)
  api.filesGet(transfer, session, d.id, dest, overwrite, core).then(
    (got) => finish(core, transfer, got, null),
    (e) => finish(core, transfer, null, asApiError(e)),
  )
  return transfer
}

/**
 * Sends the file at `path` of this computer to web session `session` (for its page's file chooser); answers the
 * upload's id, or throws the refusal. The progress is in `files.transfers` under `transfer`.
 */
export async function putFile(core: string | null, session: string, path: string, transfer: string): Promise<string> {
  const name = path.split(/[\\/]/).pop() ?? path
  begin(core, transfer, 'put', name, 0)
  try {
    const put = await api.filesPut(transfer, session, path, core)
    finish(core, transfer, put, null)
    return put.id
  } catch (e) {
    const error = asApiError(e)
    finish(core, transfer, null, error)
    throw error
  }
}

/** Ends a transfer that runs (its command then fails with `cancelled`). */
export async function cancelTransfer(core: string | null, transfer: string): Promise<void> {
  try {
    await api.filesCancel(transfer, core)
  } catch {
    // The transfer ended meanwhile, or the core is not linked: its own end says what happened.
  }
}

/** A full path of this computer: `/…` on Unix, `C:\…` or `\\server\…` on Windows. */
export const isFullPath = (p: string) => p.startsWith('/') || /^[a-z]:[\\/]/i.test(p) || p.startsWith('\\\\')

/** Whether this computer names its files the Windows way (the examples in the dialogs follow it). */
export const windowsPaths = () => /windows/i.test(navigator.userAgent)
