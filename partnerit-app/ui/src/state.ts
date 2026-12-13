// The application state that Rust keeps (screen, account, messages) as the page sees it: read once at the start and
// replaced by every `app-state` event.
import { listen } from '@tauri-apps/api/event'
import { reactive } from 'vue'
import { api, setShownCore, type AppState } from './api'

export const app = reactive({ state: null as AppState | null })

function setState(state: AppState): void {
  // The active core is the target of the commands that name no core and the core of the lists shown one core at a time.
  setShownCore(state.active_core)
  app.state = state
}

/** Subscribes first, then reads, so a change between the two is not lost. */
export async function initAppState(): Promise<void> {
  await listen<AppState>('app-state', (e) => setState(e.payload))
  setState(await api.appState())
}

/**
 * The application works standalone: no account, no server, no synchronisation. Not the development build without a
 * login, which has no account either but is not a work mode.
 */
export function isStandalone(): boolean {
  return app.state?.dev_no_login === false && app.state.work_mode.value === 'standalone'
}
