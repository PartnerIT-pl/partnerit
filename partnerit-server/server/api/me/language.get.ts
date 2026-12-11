import { readLanguage } from '../../lib/preferences'

// The signed-in user's stored language choice and the language this request is served in.
export default defineEventHandler(async (event) => {
  const app = await getApp()
  const session = await app.auth.api.getSession({ headers: event.headers })
  if (!session) throw createError({ statusCode: 401, statusMessage: 'unauthorized', message: 'sign in first' })
  return { language: await readLanguage(app.db, session.user.id), locale: await requestLocale(event) }
})
