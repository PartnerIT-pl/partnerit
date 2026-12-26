// The window's list of PartnerIT cores as the page sees it (src-tauri/src/cores.rs): read once at the start and
// replaced by every `cores-changed` event. The texts of a core (its label, how it is reached, the state of its link)
// are made here, so the registration, the settings, the status bar and the screen of a failed link say the same
// words.
//
// The local core has no name of its own: the page names it "This computer" / "Ten komputer" wherever a core is named
// (lists, tags, the status bar, dialogs), and a sentence that would quote it ("the PartnerIT core “This computer”")
// has a form of its own for it instead (`namedText`). A registered core is named by the person, or by Rust after its
// address.
import { deadlineFrom } from './answer-deadline'
import { listen } from '@tauri-apps/api/event'
import { reactive, watch } from 'vue'
import { coresApi, listenCore, type ApiError, type CoreLinkState, type CoreLogin, type CoreQuestion, type CoreRow, type CoresView, type Delegation } from './api'
import { app, isStandalone } from './state'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

/** `questions`: the cores' open questions for the page (CoreQuestionDialog.vue), oldest first, each with its `core`. */
export const cores = reactive({ view: null as CoresView | null, questions: [] as CoreQuestion[] })

/** How long a core waits for the answer about a pairing (`CONFIRMATION_TIME_LIMIT`, crates/link/src/pairing.rs). */
const PAIRING_ANSWER_MS = 120_000

/** A question with its deadline on this page's clock: the time left the core sent with it (`answerWithinMs` in its
 *  payload, answer-deadline.ts); for a pairing whose arrival the page sees and whose core sent none, the pairing's
 *  limit. A question read from the list of open ones keeps no limit without the core's. */
function timed(q: CoreQuestion, arrived: boolean): CoreQuestion {
  const within = (q.payload as { answerWithinMs?: number | null } | null)?.answerWithinMs
  const until = deadlineFrom(within) ?? (arrived && q.kind === 'pairing' ? performance.now() + PAIRING_ANSWER_MS : null)
  return until === null ? q : { ...q, until }
}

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
  await listenCore<CoreQuestion>('core-question', (q, core) => addQuestion(timed(q, true), core))
  await listenCore<{ id: string }>('core-question-withdrawn', (w, core) => {
    cores.questions = cores.questions.filter((q) => !(q.id === w.id && q.core === core))
  })
  // A link that ends takes its questions with it; a link that comes up brings its own again (a question the core
  // asked while the link was being taken up may have reached the page before the link was shown as up and been dropped
  // above, and one withdrawn during a gap must not stay).
  const up = new Set<string>()
  watch(
    () => cores.view,
    (view) => {
      cores.questions = cores.questions.filter((q) => linkUp(q.core))
      for (const row of view?.cores ?? []) {
        const linked = row.link?.state === 'linked'
        if (linked && !up.has(row.id)) void reloadCoreQuestions(row.id)
        if (linked) up.add(row.id)
        else up.delete(row.id)
      }
    },
  )
  cores.view = await coresApi.list()
  for (const q of await coresApi.questionsOpen()) addQuestion(timed(q.payload, false), q.core)
}

/**
 * Reads the open questions of `core` again and makes the page's list of them exactly that: the page missed events of
 * the core (a gap in its link), so a question asked meanwhile is added and one withdrawn meanwhile is dropped.
 */
export async function reloadCoreQuestions(core: string): Promise<void> {
  try {
    const open = (await coresApi.questionsOpen()).filter((q) => q.core === core)
    if (!linkUp(core)) return
    // A question the page already has keeps what it knows of it (when it ends).
    const known = new Map(cores.questions.filter((q) => q.core === core).map((q) => [q.id, q]))
    cores.questions = [...cores.questions.filter((q) => q.core !== core), ...open.map((q) => known.get(q.payload.id) ?? { ...timed(q.payload, false), core })]
  } catch {
    // The link is down again: the next link reads them anew.
  }
}

/** The core the window links now. */
export function activeCore(): CoreRow | null {
  const id = app.state?.active_core ?? cores.view?.active ?? null
  return cores.view?.cores.find((c) => c.id === id) ?? null
}

/** Whether the local core is on the list (found on this computer). */
export const localListed = (): boolean => Boolean(cores.view?.cores.some((c) => c.transport === 'local'))

/** The core's name on screen: "This computer" for the local core. */
export function coreLabel(t: T, row: CoreRow | null | undefined): string {
  if (!row) return t('cores.unknown')
  if (row.transport === 'local') return t('cores.local.name')
  return row.name || row.id
}

/**
 * A sentence that names a core: `key` with the core's name in `param`, or the sentence's `…Local` form for the local
 * core ("the PartnerIT core on this computer" rather than a quoted "This computer").
 */
export function namedText(t: T, key: string, row: CoreRow | null | undefined, param = 'core', named: Record<string, unknown> = {}): string {
  if (row?.transport === 'local') return t(`${key}Local`, named)
  return t(key, { ...named, [param]: coreLabel(t, row) })
}

// ---- which core a thing belongs to (tabs, session lists, questions, holds)
//
// Every core numbers its own terminals, questions, holds and agents, so the page keys and matches them by core and id
// (`itemKey`). On screen a thing names its core only when that tells the person something: while the window holds
// links to more than one core, or when the thing belongs to a core that is not the active one. With a single core in
// use the status bar already names it, and a name repeated on every tab and question would be noise.

/** The key of an item a core numbers itself (a question, a hold, a terminal, an agent): its core and its id. */
export const itemKey = (core: string | null | undefined, id: string | number): string => `${core ?? ''}\u0000${id}`

/** The row of the core `id` on the list of cores. */
export const coreRow = (id: string | null | undefined): CoreRow | undefined => (id ? cores.view?.cores.find((c) => c.id === id) : undefined)

/** Whether the window holds a live link to the core of this row: linked, or being linked again after a break. */
export const holdsLink = (row: CoreRow): boolean => row.link?.state === 'linked' || (row.link?.state === 'failed' && Boolean(row.link.reconnect))

/**
 * Whether the core can do `capability` (a command such as `issues_list`, or a link method such as `view.open`), as its
 * welcome listed it. True while it is not linked or listed nothing: the call then decides, and an older core answers
 * `unknown_command`. False only for a linked core that left the name out: the page marks the feature as needing a newer
 * core ("update the core to use this") instead of calling it.
 */
export function coreSupports(core: string | CoreRow | null | undefined, capability: string): boolean {
  const row = typeof core === 'string' || core == null ? coreRow(core) : core
  const link = row?.link
  if (link?.state !== 'linked' || !Array.isArray(link.capabilities) || link.capabilities.length === 0) return true
  return link.capabilities.includes(capability)
}

/** How many cores the window holds a live link to now. */
export const linkedCount = (): number => cores.view?.cores.filter(holdsLink).length ?? 0

/** A core's name where a line or a tag already says "Core": the same as `coreLabel`. */
export const coreShortName = coreLabel

/** Whether a thing of the core `core` names its core on screen (see the head of this part). */
export function coreTagShown(core: string | null | undefined): boolean {
  if (!core) return false
  return linkedCount() > 1 || core !== (app.state?.active_core ?? cores.view?.active ?? null)
}

/** The core a thing belongs to, by its short name, when it is to be named; null otherwise. */
export function coreTag(t: T, core: string | null | undefined): string | null {
  if (!coreTagShown(core)) return null
  return coreRow(core) ? coreShortName(t, coreRow(core)) : (core ?? null)
}

/** Whether the window's link to `core` is down and being linked again: what its tabs show is the last picture. */
export function coreLinkDown(core: string | null | undefined): boolean {
  const row = coreRow(core)
  return row?.link?.state === 'failed' && Boolean(row.link.reconnect)
}

/** Where the core is, as one literal: `account@host:port` for WSS and RDP, the destination for SSH; none for the local core. */
export function coreAddress(row: CoreRow): string | null {
  if (row.transport === 'wss' || row.transport === 'rdp') return `${row.account ?? ''}@${row.host ?? ''}${row.port ? `:${row.port}` : ''}`
  if (row.transport === 'ssh') return row.destination ?? null
  return null
}

/** How the core is reached, in words: "Locally", "Over the web (WSS)", "Over SSH", "Over RDP". */
export const transportText = (t: T, row: CoreRow): string => t(`cores.transport.${row.transport}`)

/**
 * The failures that end a link which was up, without a retry by the window: it was lost, another window took the core
 * over, or the core stopped. They need the person's attention (a warning), not a repair (danger).
 */
export const LINK_ENDED = ['core_link_lost', 'core_link_taken_over', 'core_link_stopped']

/** The tone of a link state: the colour that repeats its words and icon. */
export function linkTone(s: CoreLinkState | undefined): 'success' | 'neutral' | 'warning' | 'danger' {
  switch (s?.state) {
    case 'linked':
      return 'success'
    case 'connecting':
      return 'neutral'
    case 'failed':
      return LINK_ENDED.includes(s.code) ? 'warning' : 'danger'
    default:
      return 'warning'
  }
}

/**
 * The link state in two or three words, for the status bar and the list: "Linked", "Linking…", "Link lost", "Linking
 * again…" (a broken link the window links again by itself), "In another window" (another window took the core over),
 * "Stopped" (the core stopped).
 */
export function linkShort(t: T, s: CoreLinkState | undefined): string {
  if (!s) return t('cores.state.none')
  if (s.state === 'failed' && s.reconnect) return t('cores.state.reconnecting')
  if (s.state === 'failed' && s.code === 'core_link_taken_over') return t('cores.state.takenOver')
  if (s.state === 'failed' && s.code === 'core_link_stopped') return t('cores.state.stopped')
  if (s.state === 'failed') return s.code === 'core_link_lost' ? t('cores.state.lost') : t('cores.state.failed')
  return t(`cores.state.${s.state}`)
}

/** Why a link failed, as a sentence (`cores.link.<code>`); a code this page does not know still gets words. */
export function linkReason(t: T, te: Te, code: string): string {
  return te(`cores.link.${code}`) ? t(`cores.link.${code}`) : t('cores.link.other', { code })
}

const TAKEN_VIA = ['ssh', 'wss', 'tls', 'rdp', 'local']

/**
 * Why a link failed, from its whole state: after a takeover it names the other window and how it is linked, as the
 * core said (`taken_over`; `?` for what it did not say, which the sentence then leaves out), else as `linkReason`.
 * The window's English `detail` says the same and is not needed beside it.
 */
export function linkReasonOf(t: T, te: Te, s: Extract<CoreLinkState, { state: 'failed' }>, coreTransport?: CoreRow['transport']): string {
  // Only a web core asks for a pairing code; every other core takes the window's key anew at the next try.
  if (s.code === 'window_key_not_accepted' && coreTransport) return t(coreTransport === 'wss' ? 'cores.link.windowKeyPair' : 'cores.link.windowKeyAgain')
  const by = s.code === 'core_link_taken_over' ? s.taken_over : undefined
  if (!by) return linkReason(t, te, s.code)
  const window = by.window && by.window !== '?' ? by.window : null
  const transport = by.transport && by.transport !== '?' ? by.transport : null
  if (!window && !transport) return linkReason(t, te, s.code)
  const via = transport ? (TAKEN_VIA.includes(transport) ? t(`cores.takenOver.via.${transport}`) : t('cores.takenOver.via.other', { transport })) : ''
  const lead = window && via ? t('cores.takenOver.named', { window, via }) : window ? t('cores.takenOver.window', { window }) : t('cores.takenOver.transport', { via })
  return `${lead} ${t('cores.takenOver.rest')}`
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

/** Why PowerShell did not start in a Windows session, for a link, a check and an installation alike (`rdp_link.rs`). */
export const RDP_START_CODES = new Set(['rdp_worker_unavailable', 'rdp_shell_not_answering', 'rdp_run_box_missing', 'rdp_input_not_seen', 'rdp_no_picture'])

/** What to do about a failed sign-in to a Windows session that no field of the form can put right; null for other codes. */
export function rdpAdvice(t: T, code: string): string | null {
  return code === 'rdp_logon_ended' || RDP_START_CODES.has(code) ? t(`cores.failed.advice.${code}`) : null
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
    if (login.through && coreRow(login.through)?.transport === 'local')
      return login.name ? t('cores.login.signedInThroughLocal', { name: login.name }) : t('cores.login.throughLocal')
    const through = throughLabel(t, login)
    if (through) return login.name ? t('cores.login.signedInThrough', { name: login.name, core: through }) : t('cores.login.through', { core: through })
    return login.name ? t('cores.login.signedIn', { name: login.name }) : t('cores.login.signedInPlain')
  }
  return t(login.state === 'needs_login' ? 'cores.login.needsLogin' : 'cores.login.signedOut')
}

/** That a revoked window may still hold a login of the core, and what ends it; null when none does. */
export function revokedCopyText(t: T, login: CoreLogin | null): string | null {
  const why = login?.revoked_copy
  return why ? t(`cores.login.revokedCopy.${why === 'needs_login' || why === 'network' ? why : 'other'}`) : null
}

/** The tone of a login: signed in is a success, a login that ended needs attention, none yet is neutral. */
export const loginTone = (login: CoreLogin): 'success' | 'neutral' | 'warning' =>
  login.state === 'signed_in' ? 'success' : login.state === 'needs_login' ? 'warning' : 'neutral'

// ---- the single sign-on of a core (`delegation` of its row of the list, server mode)

/** The single sign-on of `core` (none: the active core) as its row says; null while none was tried. */
export function delegationOf(core?: string | null): Delegation | null {
  const row = core ? cores.view?.cores.find((c) => c.id === core) : activeCore()
  if (!row?.delegation || isStandalone()) return null
  return row.delegation
}

/** The single sign-on of the active core. */
export const delegationShown = (): Delegation | null => delegationOf()

/** The core a single sign-on goes through, by its short name; null before the first core is asked. */
function delegationThrough(t: T, d: Delegation): string | null {
  return d.through ? coreShortName(t, coreRow(d.through) ?? null) || d.through : null
}

/** The single sign-on in words: "Signing in through “Jumphost”…", "Signed in through “Jumphost”", or why it failed. */
export function delegationText(t: T, te: Te, d: Delegation): string {
  const through = delegationThrough(t, d)
  if (d.state === 'signing_in') return through ? t('cores.sso.signingInThrough', { core: through }) : t('cores.sso.signingIn')
  if (d.state === 'signed_in') return through ? t('cores.sso.signedInThrough', { core: through }) : t('cores.sso.signedIn')
  const code = d.code ?? 'other'
  const reason = te(`cores.sso.code.${code}`) ? t(`cores.sso.code.${code}`) : t('cores.sso.code.other', { code })
  return `${t('cores.sso.failed')} ${reason}`
}

/** The tone of a single sign-on: under way is neutral, done a success, failed needs attention. */
export const delegationTone = (d: Delegation): 'success' | 'neutral' | 'warning' =>
  d.state === 'signed_in' ? 'success' : d.state === 'failed' ? 'warning' : 'neutral'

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
