// The window's list of PartnerIT cores as the page sees it (src-tauri/src/cores.rs): read once at the start and
// replaced by every `cores-changed` event. The texts of a core (its label, how it is reached, the state of its link)
// are made here, so the registration, the settings, the status bar and the screen of a failed link say the same
// words.
//
// The local core has no name of its own: the page names it ("Core" / "Rdzeń"). A registered core is named by the
// person, or by Rust after its address.
import { listen } from '@tauri-apps/api/event'
import { reactive, watch } from 'vue'
import { coresApi, listenCore, type ApiError, type CoreLinkState, type CoreLogin, type CoreQuestion, type CoreRow, type CoresView } from './api'
import { app, isStandalone } from './state'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

/** `questions`: the cores' open questions for the page (CoreQuestionDialog.vue), oldest first, each with its `core`. */
export const cores = reactive({ view: null as CoresView | null, questions: [] as CoreQuestion[] })

/** Keeps a question of `core` unless the page has it (question ids are each core's own). */
function addQuestion(q: CoreQuestion, core: string): void {
  if (!cores.questions.some((o) => o.id === q.id && o.core === core)) cores.questions.push({ ...q, core })
}

/** Whether the window's link to `core` is up, by its row of the list. */
const linkUp = (core: string | undefined): boolean => cores.view?.cores.find((c) => c.id === core)?.link?.state === 'linked'

/**
 * Subscribes first, then reads, so a change between the two is not lost. The questions asked before the page
 * subscribed are listed by `core_questions_open`.
 */
export async function initCores(): Promise<void> {
  await listen<CoresView>('cores-changed', (e) => {
    cores.view = e.payload
  })
  await listenCore<CoreQuestion>('core-question', (q, core) => addQuestion(q, core))
  await listenCore<{ id: string }>('core-question-withdrawn', (w, core) => {
    cores.questions = cores.questions.filter((q) => !(q.id === w.id && q.core === core))
  })
  // A link that ends takes its questions with it.
  watch(
    () => cores.view,
    () => {
      cores.questions = cores.questions.filter((q) => linkUp(q.core))
    },
  )
  cores.view = await coresApi.list()
  for (const q of await coresApi.questionsOpen()) addQuestion(q.payload, q.core)
}

/** The core the window links now. */
export function activeCore(): CoreRow | null {
  const id = app.state?.active_core ?? cores.view?.active ?? null
  return cores.view?.cores.find((c) => c.id === id) ?? null
}

/** Whether the local core is on the list (found on this computer). */
export const localListed = (): boolean => Boolean(cores.view?.cores.some((c) => c.transport === 'local'))

/** The core's name on screen. */
export function coreLabel(t: T, row: CoreRow | null | undefined): string {
  if (!row) return t('cores.unknown')
  if (row.transport === 'local') return t('cores.local.name')
  return row.name || row.id
}

/** Where the core is, as one literal: `account@host:port` for WSS, the destination for SSH; none for the local core. */
export function coreAddress(row: CoreRow): string | null {
  if (row.transport === 'wss') return `${row.account ?? ''}@${row.host ?? ''}${row.port ? `:${row.port}` : ''}`
  if (row.transport === 'ssh') return row.destination ?? null
  return null
}

/** How the core is reached, in words: "On this computer", "Over the web (WSS)", "Over SSH". */
export const transportText = (t: T, row: CoreRow): string => t(`cores.transport.${row.transport}`)

/** The tone of a link state: the colour that repeats its words and icon. */
export function linkTone(s: CoreLinkState | undefined): 'success' | 'neutral' | 'warning' | 'danger' {
  switch (s?.state) {
    case 'linked':
      return 'success'
    case 'connecting':
      return 'neutral'
    case 'failed':
      return s.code === 'core_link_lost' || s.code === 'core_link_taken_over' ? 'warning' : 'danger'
    default:
      return 'warning'
  }
}

/**
 * The link state in two or three words, for the status bar and the list: "Linked", "Linking…", "Link lost", "Linking
 * again…" (a broken link the window links again by itself), "In another window" (another window took the core over).
 */
export function linkShort(t: T, s: CoreLinkState | undefined): string {
  if (!s) return t('cores.state.none')
  if (s.state === 'failed' && s.reconnect) return t('cores.state.reconnecting')
  if (s.state === 'failed' && s.code === 'core_link_taken_over') return t('cores.state.takenOver')
  if (s.state === 'failed') return s.code === 'core_link_lost' ? t('cores.state.lost') : t('cores.state.failed')
  return t(`cores.state.${s.state}`)
}

/** Why a link failed, as a sentence (`cores.link.<code>`); a code this page does not know still gets words. */
export function linkReason(t: T, te: Te, code: string): string {
  return te(`cores.link.${code}`) ? t(`cores.link.${code}`) : t('cores.link.other', { code })
}

/**
 * The text of an error of the cores' commands: `errors.<code>` first, then the link's words for a handshake's code
 * (`untrusted_certificate`, `handshake_timeout`, …); `core_not_unpaired` names why the core could not be reached.
 */
export function coreErrorText(t: T, te: Te, e: ApiError): string {
  const data = (e.data && typeof e.data === 'object' ? e.data : {}) as Record<string, unknown>
  if (e.code === 'core_not_unpaired') return t('errors.core_not_unpaired', { reason: linkReason(t, te, String(data.reason ?? 'other')) })
  if (te(`errors.${e.code}`)) return t(`errors.${e.code}`, { detail: '', ...data })
  if (te(`cores.link.${e.code}`)) return t(`cores.link.${e.code}`)
  return t('errors.unknown', { detail: e.code })
}

// ---- the login of a core

/**
 * The login of a core as far as the window knows it: the core's own (`row.login`) when Rust sends it, else for the core
 * in use what the application's state says (the workspace with an account: signed in; the login screen: not signed in,
 * or in need of a new login). Null when nothing is known (another core, a link that is not up, the standalone mode).
 */
export function coreLogin(row: CoreRow): CoreLogin | null {
  const s = app.state
  if (!s || isStandalone() || s.dev_no_login) return null
  if (row.login) return row.login
  if (!row.active || s.core?.state !== 'linked') return null
  if (s.screen === 'workspace' && s.account) return { state: 'signed_in', name: s.account.name || s.account.id, through: null }
  if (s.screen === 'login') return { state: s.notice === 'core_needs_login' ? 'needs_login' : 'signed_out' }
  return null
}

/** The core a login came through, by its name on screen; null after an interactive login. */
export function throughLabel(t: T, login: CoreLogin | null): string | null {
  if (!login?.through) return null
  const row = cores.view?.cores.find((c) => c.id === login.through)
  return row ? coreLabel(t, row) : login.through
}

/** A core's login in words: "Signed in as Anna Nowak", "… through the core Jumphost", "Not signed in", "Needs a new login". */
export function loginText(t: T, login: CoreLogin): string {
  if (login.state === 'signed_in') {
    const through = throughLabel(t, login)
    if (through) return login.name ? t('cores.login.signedInThrough', { name: login.name, core: through }) : t('cores.login.through', { core: through })
    return login.name ? t('cores.login.signedIn', { name: login.name }) : t('cores.login.signedInPlain')
  }
  return t(login.state === 'needs_login' ? 'cores.login.needsLogin' : 'cores.login.signedOut')
}

/** The tone of a login: signed in is a success, a login that ended needs attention, none yet is neutral. */
export const loginTone = (login: CoreLogin): 'success' | 'neutral' | 'warning' =>
  login.state === 'signed_in' ? 'success' : login.state === 'needs_login' ? 'warning' : 'neutral'

// ---- the pairing code: 16 characters of Crockford's base32, shown in four groups (`ABCD-EFGH-JKMN-PQRS`)

const CODE_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
const CODE_LENGTH = 16

/**
 * The characters of a typed code as the core reads them (crates/link `PairingCode::parse`): dashes and spaces are
 * left out, letters are upper case, I and L are 1, O is 0. `null` when a character is not one of the code's.
 */
export function codeChars(text: string): string | null {
  let out = ''
  for (const ch of text.replace(/[\s-]/g, '').toUpperCase()) {
    const c = ch === 'I' || ch === 'L' ? '1' : ch === 'O' ? '0' : ch
    if (!CODE_ALPHABET.includes(c)) return null
    out += c
  }
  return out
}

/** Whether the text is a whole pairing code. */
export const codeComplete = (text: string): boolean => codeChars(text)?.length === CODE_LENGTH

/** The typed code in groups of four, as the core shows it; text that is not a code is left as typed. */
export function codeGroups(text: string): string {
  const chars = codeChars(text)
  if (chars === null || chars.length > CODE_LENGTH) return text
  return (chars.match(/.{1,4}/g) ?? []).join('-')
}
