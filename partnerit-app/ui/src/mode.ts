// The change of the work mode as the page sees it. The command ends every terminal, session and agent and restarts the
// application: a normal build never answers it, because the window closes and opens again in the new mode. A build
// that runs the window's self-test, and the development preview, answer instead, and the page then stays on its
// "restarting" state. An error (the settings file could not be written, the mode is pinned) comes back at once,
// before anything has ended.
import { api, asApiError, type ApiError, type WorkMode } from './api'

export const WORK_MODES: readonly WorkMode[] = ['standalone', 'server']

/** Asks for the mode; resolves to null when the application took it, or to the error it refused it with. */
export async function changeWorkMode(mode: WorkMode): Promise<ApiError | null> {
  try {
    await api.workModeSet(mode)
    return null
  } catch (e) {
    return asApiError(e)
  }
}
