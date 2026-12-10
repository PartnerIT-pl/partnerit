import { invoke } from '@tauri-apps/api/core'
import { createApp } from 'vue'
import App from './App.vue'
import { setupI18n } from './i18n'
import './style.css'
import { vTip } from './tooltip'

setupI18n().then(async (i18n) => {
  createApp(App).use(i18n).directive('tip', vTip).mount('#app')
  // The scripted check runs only when Rust says so (feature `ui-selftest` and PARTNERIT_UI_SELFTEST=1).
  if ('__TAURI_INTERNALS__' in window) {
    const cfg = await invoke<{ enabled: boolean; lang_env: string | null; case: string | null }>('selftest_config')
    if (cfg.enabled) {
      const { runSelftest } = await import('./selftest')
      void runSelftest(i18n, cfg.lang_env, cfg.case)
    }
  }
})
