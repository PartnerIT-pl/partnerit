import { invoke } from '@tauri-apps/api/core'
import { getCurrentWindow } from '@tauri-apps/api/window'
import { createApp } from 'vue'
import App from './App.vue'
import DisplayWindow from './components/DisplayWindow.vue'
import { setupI18n } from './i18n'
import { trackInputModality } from './input-modality'
import './style.css'
import { vTip } from './tooltip'
import { trackTyping } from './typing'
import { dropBrowserDefaults } from './webview-defaults'
import { isTabWindow } from './window-kind'

/** A separate window of a display session (src-tauri/src/display_windows.rs, labelled `display-<n>`) mounts only the session's view. A window
 *  of tabs (`tab-<n>`) mounts the application like the main one, which leaves out what is the main window's (window-kind.ts). */
const displayWindow = '__TAURI_INTERNALS__' in window && getCurrentWindow().label.startsWith('display-')

trackInputModality()
trackTyping()
dropBrowserDefaults()

setupI18n().then(async (i18n) => {
  if (displayWindow) {
    createApp(DisplayWindow).use(i18n).directive('tip', vTip).mount('#app')
    return
  }
  createApp(App).use(i18n).directive('tip', vTip).mount('#app')
  // The scripted check runs only when Rust says so (feature `ui-selftest` and PARTNERIT_UI_SELFTEST=1).
  // It drives the main window; a window of tabs may not ask for it.
  if ('__TAURI_INTERNALS__' in window && !isTabWindow()) {
    const cfg = await invoke<{ enabled: boolean; lang_env: string | null; case: string | null }>('selftest_config')
    if (cfg.enabled) {
      const { runSelftest } = await import('./selftest')
      void runSelftest(i18n, cfg.lang_env, cfg.case)
    }
  }
})
