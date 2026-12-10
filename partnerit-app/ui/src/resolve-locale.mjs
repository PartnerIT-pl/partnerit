// Locale resolution shared by the UI and its check script. Plain .mjs so that Node can import it
// directly; the types are in resolve-locale.d.mts. Mirrors `Locale::from_tag` in crates/i18n:
// a tag resolves to "pl" exactly when its primary language subtag is "pl" (case-insensitive,
// "-" or "_" as separator, any ".encoding" or "@modifier" suffix ignored); everything else is "en".

/**
 * @param {string | null | undefined} tag
 * @returns {'en' | 'pl'}
 */
export function resolveLocale(tag) {
  const base = String(tag ?? '').trim().split(/[.@]/)[0]
  const primary = base.split(/[-_]/)[0]
  return primary.toLowerCase() === 'pl' ? 'pl' : 'en'
}
