import { z } from 'zod'
import { writeLanguage } from '../../lib/preferences'

// The signed-in user sets the language of the server's pages: "pl", "en", or "auto" (follow the browser's
// Accept-Language). Any signed-in user may do it for themselves; no role is needed. The choice is stored on the server
// and copied into the `partnerit_lang` cookie so that the sign-in page follows it too.
const body = z.object({ language: z.enum(['pl', 'en', 'auto']) }).strict()

export default defineEventHandler(async (event) => {
  const app = await getApp()
  const origin = getRequestHeader(event, 'origin')
  if (origin && origin !== new URL(app.env.baseUrl).origin) throw createError({ statusCode: 403, statusMessage: 'forbidden', message: 'cross-origin request refused' })
  const session = await app.auth.api.getSession({ headers: event.headers })
  if (!session) throw createError({ statusCode: 401, statusMessage: 'unauthorized', message: 'sign in first' })
  const parsed = body.safeParse(await readBody(event).catch(() => undefined))
  if (!parsed.success) throw createError({ statusCode: 400, statusMessage: 'bad request', message: 'language must be "pl", "en" or "auto"' })
  const { language } = parsed.data
  await writeLanguage(app.db, session.user.id, language)
  writeLanguageCookie(event, language, new URL(app.env.baseUrl).protocol === 'https:')
  // The language the pages now use for this person: the choice itself, or the browser's for "auto".
  return { language, locale: language === 'auto' ? headerLocale(event) : language }
})
