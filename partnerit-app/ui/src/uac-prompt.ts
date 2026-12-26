// What Windows shows an account before the elevated installation of a core (`uac_prompt` of a plan, `prompt` of
// `core-install-uac`; core_install/plan.rs `uac_prompt`), as the page's words are keyed by it:
//   consent      Yes or No for an administrator;
//   credentials  an administrator's name and password for a standard account;
//   silent       nothing: the account is an administrator and Windows' policy elevates without asking;
//   unknown      the sign-in did not tell, or a value this page does not know.
// No imports: scripts/check-i18n.mjs reads this file and checks that every key below exists in both catalogues.

export const UAC_PROMPTS = ['consent', 'credentials', 'silent', 'unknown'] as const
export type UacPromptKind = (typeof UAC_PROMPTS)[number]

export const uacPromptKind = (p: string | null | undefined): UacPromptKind => UAC_PROMPTS.find((k) => k === p) ?? 'unknown'

/** Texts with words for each of the four (under `cores.install`): the prompt is appended to them. */
export const UAC_TEXTS = ['kind.windows.elevated_uac.hint_', 'root.windowsUac.', 'uac.how.', 'outcome.next.windows_uac_declined.'] as const
/** Texts that speak of a prompt to answer (under `cores.install`), each with a `_silent` variant that does not. */
export const UAC_SILENT_TEXTS = [
  'kind.windows.elevated_uac.title',
  'question.introWindowsUac',
  'uac.title',
  'uac.left',
  'uac.lastMinute',
  'uac.keys',
  'outcome.code.windows_uac_declined',
  'outcome.code.windows_uac_timeout',
  'outcome.next.windows_uac_timeout',
  'outcome.next.windows_uac_unavailable',
] as const

export const uacText = (text: (typeof UAC_TEXTS)[number], p: UacPromptKind) => `cores.install.${text}${p}`
export const uacWords = (text: (typeof UAC_SILENT_TEXTS)[number], p: UacPromptKind) => `cores.install.${text}${p === 'silent' ? '_silent' : ''}`

/** How long a `silent` installation may take to start before its session is shown: the policy may have been read
 *  wrongly, or other software on the computer may ask. */
export const SILENT_WAIT_MS = 15_000
