// The language of the server's pages, for the control in the user's settings (the interface part is built by the
// designer; this is its logic). `choice` (type LanguageChoice, from shared/utils/locale.ts) is what the person stored: "pl", "en" or "auto" (follow the browser).
// `set` stores the choice on the server (PUT /api/me/language) and switches the open page at once, without a reload.
// It throws the failed `$fetch` error (see `statusOf` in useSession.ts) so that the caller can show it.

export function useLanguage() {
  const { setLocale } = useI18n()
  const choice = useState<LanguageChoice | null>('language-choice', () => null)
  const saving = ref(false)

  /** Reads the stored choice (GET /api/me/language); needs a session. */
  async function load(): Promise<LanguageChoice> {
    const result = await $fetch<{ language: LanguageChoice }>('/api/me/language')
    choice.value = result.language
    return result.language
  }

  async function set(language: LanguageChoice): Promise<void> {
    saving.value = true
    try {
      const result = await $fetch<{ language: LanguageChoice; locale: 'en' | 'pl' }>('/api/me/language', { method: 'PUT', body: { language }, signal: AbortSignal.timeout(CHANGE_MS) })
      choice.value = result.language
      await setLocale(result.locale)
      useState<'en' | 'pl'>('app-locale').value = result.locale
    } finally {
      saving.value = false
    }
  }

  return { choice, saving, load, set }
}
