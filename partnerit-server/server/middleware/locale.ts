// Resolves the interface language of a page request before the page is rendered, so that server-side rendering
// (and with it the hydrated page) uses the language of the person who asked: no flash of the other language.
// app/plugins/locale.ts reads the result from the event. Routes of the API, build assets and files are skipped.
export default defineEventHandler(async (event) => {
  const path = event.path.split('?')[0] ?? ''
  if (path.startsWith('/api/') || path.startsWith('/_nuxt/') || path.startsWith('/__nuxt') || /\.[A-Za-z0-9]+$/.test(path)) return
  await requestLocale(event)
})
