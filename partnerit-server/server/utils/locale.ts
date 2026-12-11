// Language of the server's pages and of human-facing messages produced by API routes. It is chosen per request
// (see `requestLocale`), never from the server's environment. Messages for AI agents, audit records and log lines
// are not translated and must not use these helpers.
import type { H3Event } from 'h3'
import en from '../../i18n/locales/en.json'
import pl from '../../i18n/locales/pl.json'
import { readLanguage } from '../lib/preferences'

type Messages = { [key: string]: string | Messages }

const catalogues: Record<AppLocale, Messages> = { en, pl }

/** The cookie that carries a person's explicit choice, so that the sign-in page already follows it. */
export const LANGUAGE_COOKIE = 'partnerit_lang'

declare module 'h3' {
  interface H3EventContext {
    locale?: AppLocale
  }
}

function find(messages: Messages, key: string): string | undefined {
  let node: string | Messages | undefined = messages
  for (const part of key.split('.')) {
    if (node === undefined || typeof node === 'string') return undefined
    node = node[part]
  }
  return typeof node === 'string' ? node : undefined
}

/** The language of the browser alone: the Accept-Language header of this request. */
export function headerLocale(event: H3Event): AppLocale {
  return localeFromAcceptLanguage(getRequestHeader(event, 'accept-language'))
}

/**
 * Writes the cookie for an explicit choice ("pl" or "en") and removes it for "auto". The cookie holds no secret and
 * no session: it is only a copy of the preference stored on the server, for the visits before sign-in.
 */
export function writeLanguageCookie(event: H3Event, choice: LanguageChoice, secure: boolean): void {
  if (choice === 'auto') deleteCookie(event, LANGUAGE_COOKIE, { path: '/' })
  else setCookie(event, LANGUAGE_COOKIE, choice, { path: '/', sameSite: 'lax', httpOnly: true, secure, maxAge: 60 * 60 * 24 * 365 })
}

/**
 * The language of this request, resolved once and kept on the event:
 *   1. a signed-in user's stored choice ("pl" or "en") wins, on every page;
 *   2. otherwise, without a session, the cookie written by an earlier choice (the sign-in page follows it);
 *   3. otherwise the browser's Accept-Language (Polish only when its first language is Polish, English otherwise).
 * For a signed-in user the cookie is brought in line with the stored choice. When the database cannot be reached the
 * request falls back to the cookie and the header: a page never fails because of its language.
 */
export async function requestLocale(event: H3Event): Promise<AppLocale> {
  if (event.context.locale) return event.context.locale
  const header = getRequestHeader(event, 'accept-language')
  const cookie = getCookie(event, LANGUAGE_COOKIE)
  let signedIn = false
  let stored: LanguageChoice | null = null
  // A request without any cookie cannot carry a session: no lookup.
  if (getRequestHeader(event, 'cookie')) {
    try {
      const app = await getApp()
      const session = await app.auth.api.getSession({ headers: event.headers })
      if (session) {
        signedIn = true
        stored = await readLanguage(app.db, session.user.id)
        const secure = new URL(app.env.baseUrl).protocol === 'https:'
        if (stored === 'auto' ? cookie !== undefined : cookie !== stored) writeLanguageCookie(event, stored, secure)
      }
    } catch {
      signedIn = false
    }
  }
  const locale = pickLocale({ signedIn, stored, cookie, header })
  event.context.locale = locale
  return locale
}

/** Looks up a dotted key; falls back to English, then to the key itself. `{name}` placeholders are substituted. */
export function tServer(key: string, args: Record<string, string> = {}, locale: AppLocale = 'en'): string {
  const text = find(catalogues[locale], key) ?? find(catalogues.en, key) ?? key
  return text.replace(/\{(\w+)\}/g, (match, name: string) => args[name] ?? match)
}
