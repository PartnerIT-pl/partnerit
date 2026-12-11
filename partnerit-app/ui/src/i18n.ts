import { createI18n } from 'vue-i18n'
import { setDateLocale } from './datetime'
import { resolveLocale, type AppLocale } from './resolve-locale.mjs'
import en from './locales/en.json'
import pl from './locales/pl.json'

/** Asks the Rust side for the operating system language; outside Tauri falls back to the browser language. */
async function detectLocale(): Promise<AppLocale> {
  if ('__TAURI_INTERNALS__' in window) {
    try {
      const { invoke } = await import('@tauri-apps/api/core')
      return resolveLocale(await invoke<string>('get_locale'))
    } catch {
      // Fall through to the browser language.
    }
  }
  return resolveLocale(navigator.language)
}

export async function setupI18n() {
  const locale = await detectLocale()
  document.documentElement.lang = locale
  setDateLocale(locale)
  return createI18n({
    legacy: false,
    locale,
    fallbackLocale: 'en',
    messages: { en, pl },
  })
}
