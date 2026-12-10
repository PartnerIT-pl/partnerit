// The interface language comes from the LANG environment variable of the server process.
// It is resolved on the server for every request and handed to the browser through the payload,
// so server-side rendering and hydration use the same language.
export default defineNuxtPlugin({
  name: 'locale-from-server',
  dependsOn: ['i18n:plugin'],
  async setup(nuxtApp) {
    const locale = useState<AppLocale>('app-locale', () => (import.meta.server ? resolveLocale(process.env.LANG) : 'en'))
    await nuxtApp.$i18n.setLocale(locale.value)
  },
})
