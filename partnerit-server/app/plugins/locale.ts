// The interface language of a page is resolved on the server for every request (server/utils/locale.ts: the signed-in
// user's stored choice, the cookie of an earlier choice, the browser's Accept-Language) by server/middleware/locale.ts.
// It travels to the browser in the payload, so server-side rendering and hydration use the same language.
export default defineNuxtPlugin({
  name: 'locale-from-server',
  dependsOn: ['i18n:plugin'],
  async setup(nuxtApp) {
    const locale = useState<AppLocale>('app-locale', () => (import.meta.server ? (useRequestEvent()?.context.locale ?? 'en') : 'en'))
    await nuxtApp.$i18n.setLocale(locale.value)
  },
})
