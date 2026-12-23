export default defineNuxtConfig({
  compatibilityDate: '2026-12-06',
  devtools: { enabled: false },
  telemetry: false,
  modules: ['@nuxtjs/i18n'],
  app: {
    head: {
      meta: [
        { name: 'viewport', content: 'width=device-width, initial-scale=1, viewport-fit=cover' },
        // Both themes are drawn by the pages' own tokens (app/assets/css/tokens.css); the browser draws its own parts
        // (form controls, scroll bars, the page before the styles load) in the matching scheme.
        { name: 'color-scheme', content: 'light dark' },
        // The reader's text size set in the operating system scales the page (sizes are in rem).
        { name: 'text-scale', content: 'scale' },
        { name: 'theme-color', content: '#ffffff', media: '(prefers-color-scheme: light)' },
        { name: 'theme-color', content: '#202328', media: '(prefers-color-scheme: dark)' },
        // The sign-in and invitation addresses carry one-time values in their query: never send them to another site.
        { name: 'referrer', content: 'same-origin' },
        { name: 'robots', content: 'noindex, nofollow' },
        { name: 'format-detection', content: 'telephone=no' },
      ],
      link: [
        { rel: 'icon', type: 'image/svg+xml', href: '/favicon.svg' },
        { rel: 'apple-touch-icon', href: '/apple-touch-icon.png' },
      ],
    },
  },
  css: ['~/assets/css/tokens.css', '~/assets/css/base.css', '~/assets/css/components.css', '~/assets/css/print.css'],
  i18n: {
    // The language is resolved by the server for every request (server/middleware/locale.ts: the user's stored choice,
    // the cookie of that choice, the browser's Accept-Language) and set by app/plugins/locale.ts, so the module's own
    // routing, browser detection and cookies are all switched off.
    strategy: 'no_prefix',
    defaultLocale: 'en',
    locales: [
      { code: 'en', language: 'en', name: 'English', file: 'en.json' },
      { code: 'pl', language: 'pl', name: 'Polski', file: 'pl.json' },
    ],
    detectBrowserLanguage: false,
    // vue-i18n options (fallbackLocale: 'en' for keys missing in Polish).
    vueI18n: './i18n.config.ts',
  },
  // No page of the server is shown inside a frame of another site (the administration panel and the sign-in pages are not meant to be).
  routeRules: {
    '/**': { headers: { 'content-security-policy': "frame-ancestors 'none'", 'x-frame-options': 'DENY' } },
  },
  // Configuration comes from the environment at run time (DATABASE_URL, AUTH_SECRET, BASE_URL, ...), see server/lib/env.ts.
})
