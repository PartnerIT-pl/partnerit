export type AppLocale = 'en' | 'pl'

/**
 * Resolves a locale tag. The result is "pl" exactly when the primary language subtag is "pl"
 * (case-insensitive, "-" or "_" as separator, any ".encoding" or "@modifier" suffix ignored);
 * everything else, including "C", "POSIX", an empty or missing value, is "en".
 * Same rule as `Locale::from_tag` in the desktop application's partnerit-i18n crate.
 */
export function resolveLocale(tag: string | null | undefined): AppLocale {
  const base = String(tag ?? '').trim().split(/[.@]/)[0] ?? ''
  const primary = base.split(/[-_]/)[0] ?? ''
  return primary.toLowerCase() === 'pl' ? 'pl' : 'en'
}
