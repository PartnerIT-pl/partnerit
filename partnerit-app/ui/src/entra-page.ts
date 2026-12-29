// The words of PartnerIT's page in the person's browser, from which the Microsoft sign-in starts (src-tauri/src/entra_page.html,
// job-jlix). The window process serves that page and has no translations of its own, so it gets them with the command.
export const ENTRA_PAGE_KEYS = ['computer', 'open', 'again', 'readyTitle', 'readyText', 'waitingTitle', 'waitingText', 'doneTitle', 'doneText', 'endedTitle', 'endedText'] as const

export interface EntraPage {
  lang: string
  texts: Record<string, string>
}

export const entraPage = (t: (key: string) => string, lang: string): EntraPage => ({
  lang,
  texts: Object.fromEntries(ENTRA_PAGE_KEYS.map((k) => [k, t(`rdp.entra.browserPage.${k}`)])),
})
