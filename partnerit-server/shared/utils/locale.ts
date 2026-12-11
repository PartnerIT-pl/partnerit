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

/** The interface languages a visitor can choose, and "auto" (follow the browser's Accept-Language). */
export type LanguageChoice = AppLocale | 'auto'

export function isLanguageChoice(value: unknown): value is LanguageChoice {
  return value === 'en' || value === 'pl' || value === 'auto'
}

/**
 * The language a browser asks for first: the entry of an Accept-Language header with the highest q-value (equal
 * values keep their order; `q=0` means "not acceptable" and is skipped). "pl" and "pl-*" (any case) give Polish;
 * anything else, a wildcard, a missing or malformed header gives English.
 */
export function localeFromAcceptLanguage(header: string | null | undefined): AppLocale {
  const entries: { tag: string; q: number; order: number }[] = []
  String(header ?? '')
    .slice(0, 1000)
    .split(',')
    .forEach((part, order) => {
      const [rawTag = '', ...params] = part.split(';')
      const tag = rawTag.trim()
      if (tag !== '*' && !/^[A-Za-z]{1,8}([-_][A-Za-z0-9]{1,8})*$/.test(tag)) return
      let q = 1
      for (const param of params) {
        const match = /^\s*q\s*=\s*(\d(?:\.\d{0,3})?)\s*$/i.exec(param)
        if (match) q = Number(match[1])
        else if (/^\s*q\s*=/i.test(param)) return
      }
      if (q > 0 && q <= 1) entries.push({ tag, q, order })
    })
  entries.sort((a, b) => b.q - a.q || a.order - b.order)
  return resolveLocale(entries[0]?.tag)
}

/**
 * The precedence of the interface language as one pure function. The choice stored for a signed-in user ("pl" or
 * "en") wins. A signed-in user on "auto" follows the header, whatever an older cookie says. Without a session the
 * cookie written by an earlier choice is used, and without that the header.
 */
export function pickLocale(input: { signedIn: boolean; stored?: LanguageChoice | null; cookie?: string | null; header?: string | null }): AppLocale {
  if (input.signedIn && (input.stored === 'pl' || input.stored === 'en')) return input.stored
  if (!input.signedIn && (input.cookie === 'pl' || input.cookie === 'en')) return input.cookie
  return localeFromAcceptLanguage(input.header)
}
