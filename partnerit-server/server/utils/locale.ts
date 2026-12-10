// Language of human-facing messages produced by API routes. Read once, when the server process
// starts, from the LANG environment variable. Messages for AI agents, audit records and log lines
// are not translated and must not use this helper.
import en from '../../i18n/locales/en.json'
import pl from '../../i18n/locales/pl.json'

type Messages = { [key: string]: string | Messages }

const catalogues: Record<AppLocale, Messages> = { en, pl }
const activeLocale: AppLocale = resolveLocale(process.env.LANG)

function find(messages: Messages, key: string): string | undefined {
  let node: string | Messages | undefined = messages
  for (const part of key.split('.')) {
    if (node === undefined || typeof node === 'string') return undefined
    node = node[part]
  }
  return typeof node === 'string' ? node : undefined
}

/** The interface language of this server process. */
export function serverLocale(): AppLocale {
  return activeLocale
}

/** Looks up a dotted key; falls back to English, then to the key itself. `{name}` placeholders are substituted. */
export function tServer(key: string, args: Record<string, string> = {}): string {
  const text = find(catalogues[activeLocale], key) ?? find(catalogues.en, key) ?? key
  return text.replace(/\{(\w+)\}/g, (match, name: string) => args[name] ?? match)
}
