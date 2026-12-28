// The one turn of all the window's questions: ssh's for a core's link, a pairing, ssh's and su's of the sessions (in a
// dialog or on the session's tab, ssh-questions.ts), RDP's, VNC's, the consoles' and the web sessions'. One is shown at a time, and it
// stays until the person answers it, it is gone, or the person leaves its tab. A question that arrives meanwhile waits,
// whatever its kind, and the shown one says how many do. The rules are in question-rules.ts.
//
// The keyboard:
//   - a question that goes away by itself while it has the keyboard leaves it to keyboard-hold.ts, and the next question
//     waits until that has ended;
//   - a question the person did not cause (an agent's connection, a web page) does not take the keyboard while the person
//     is typing somewhere else (`calm`). On the session's tab it is shown without the keyboard; a dialog is offered in a
//     notification, or in the dialog the person is typing in (ModalDialog.vue). Both are announced. A click, or
//     Ctrl+F6, opens it; it also opens by itself once the person has stopped typing. While a connection of the person's own
//     is being made, a dialog waits as well, so that the next password question is the one they expect;
//   - a question that only waits does not hold the turn: the person's own takes it, and the waiting one goes back in line.
import { computed, nextTick, reactive, ref, watch } from 'vue'
import type { ComposerTranslation } from 'vue-i18n'
import type { Question } from './api'
import { attemptOf, dialogAttempt, personConnects } from './connect-attempt'
import { cores, itemKey } from './cores'
import { hold, startHold } from './keyboard-hold'
import { notify, withdraw } from './notify'
import { nextQuestion, SETTLE_MS, takesTurn, type Asked, type Place, type Queue } from './question-rules'
import { services } from './services'
import { lookedAt, tabOfAsker } from './ssh-questions'
import { sshLink } from './ssh-link'
import { app } from './state'
import { actOn, typingElsewhere } from './typing'
import { isTabWindow } from './window-kind'
import { activeTab, workspace, type Tab } from './workspace'

export const turn = reactive({
  key: null as string | null,
  queue: null as Queue | null,
  place: 'modal' as Place,
  /** It waits for the person to stop typing, or to open it. */
  calm: false,
})

type Any = { core?: string; id: number | string }
export const turnKey = (queue: Queue, q: Any): string => `${queue}\u0000${itemKey(q.core, q.id)}`

/** The kinds of the core's own questions that the page can ask (CoreQuestionDialog.vue). */
export const CORE_KINDS = ['pairing']

/** The order of arrival, across the cores: the lists come per core. */
const arrived = new Map<string, number>()
let arrivals = 0

const placeOfSsh = (q: Question): Place => {
  const tab = tabOfAsker(q)
  if (!tab) return 'modal'
  return lookedAt(tab) && !dialogAttempt.value ? tab.key : 'away'
}
/** The person makes this connection. */
const ofPerson = (q: { core?: string; session: string; opened_by?: 'user' | 'agent' }) => q.opened_by === 'user' || Boolean(attemptOf(q))
const ofDialog = (q: { core?: string; session: string }) => Boolean(dialogAttempt.value && attemptOf(q) === dialogAttempt.value)

/** Every question that can be asked on this screen (App.vue mounts the sessions' dialogs in the workspace only). */
const asked = computed<Asked[]>(() => {
  const of = (queue: Queue, q: Any, place: Place, own: boolean, first = false): Asked => ({ key: turnKey(queue, q), queue, place, own, first, seq: 0 })
  const working = app.state?.screen === 'workspace'
  return [
    ...sshLink.questions.map((q) => of('link', q, 'modal', false)),
    // The main window asks them (CoreQuestionDialog.vue).
    ...(isTabWindow() ? [] : cores.questions).filter((q) => CORE_KINDS.includes(q.kind)).map((q) => of('core', q, 'modal', false)),
    ...(working ? services.prompts.questions : []).map((q) => of('ssh', q, placeOfSsh(q), ofPerson(q) || Boolean(tabOfAsker(q)?.person), ofDialog(q))),
    ...services.rdpPrompts.map((q) => of('rdp', q, 'modal', ofPerson(q), ofDialog(q))),
    ...(working ? services.vncPrompts : []).map((q) => of('vnc', q, 'modal', ofPerson(q), ofDialog(q))),
    // Only an agent's console asks here.
    ...(working ? services.consolePrompts : []).map((q) => of('console', q, 'modal', false)),
    // An agent's request the person is doing in the page waits in the page's tab.
    ...(working ? services.webPrompts : [])
      .filter((q) => !services.askInPage.includes(itemKey(q.core, q.id)))
      .map((q) => of('web', q, 'modal', ofPerson(q), ofDialog(q))),
  ]
})

const partOf = (key: string): Element | null => [...document.querySelectorAll<HTMLElement>('[data-question]')].find((e) => e.dataset.question === key) ?? null

const typing = () => typingElsewhere(Boolean(activeTab()?.agent))
/** A question at `place` that the person did not cause waits now. */
const waitsAt = (place: Place) => typing() || (place === 'modal' && personConnects())

/** When the shown question took the keyboard, or would have. */
let shownAt = 0
/** The shown question is new: a key may still be meant for what was there before. */
export const justShown = (): boolean => performance.now() - shownAt < SETTLE_MS

let watching = 0
function setCalm(calm: boolean): void {
  if (turn.calm) shownAt = performance.now()
  turn.calm = calm
  window.clearInterval(watching)
  if (calm) watching = window.setInterval(() => waitsAt(turn.place) || setCalm(false), 250)
}

/** Where a dialog's keyboard came from, so it goes back there also when the dialog is gone (ModalDialog.vue). */
export const openers = new WeakMap<Element, Element | null>()

function settle(): void {
  const list = asked.value
  for (const a of list) if (!arrived.has(a.key)) arrived.set(a.key, ++arrivals)
  for (const key of arrived.keys()) if (!list.some((a) => a.key === key)) arrived.delete(key)
  const inOrder = (busy: boolean) => nextQuestion(list.map((a) => ({ ...a, seq: arrived.get(a.key)! })), busy)
  const waited = turn.calm
  if (turn.key !== null) {
    const now = list.find((a) => a.key === turn.key)
    if (now?.place === turn.place) {
      const other = turn.calm ? inOrder(true) : null
      if (!other || !takesTurn(now, other)) return
    }
    const part = partOf(turn.key)
    const act = actOn(part)
    // The session's tab opened meanwhile: a question the person has begun to answer stays where it is.
    if (now && turn.place === 'modal' && act.typed && !act.acted) return
    const tabClosed = typeof turn.place === 'number' && !workspace.tabs.some((t) => t.key === turn.place)
    if ((!now || tabClosed) && !act.acted && part?.contains(document.activeElement)) {
      startHold({ typed: act.typed, what: 'question', back: openers.get(part) ?? null })
    }
    turn.key = null
    turn.queue = null
  }
  const next = hold.active ? null : inOrder(waited || waitsAt('modal'))
  if (!next) return setCalm(false)
  turn.key = next.key
  turn.queue = next.queue
  turn.place = next.place
  shownAt = performance.now()
  setCalm(!next.own && waitsAt(next.place))
}

// At once and before the page is drawn again: the question that goes is still there with its keyboard.
watch([asked, () => hold.active], settle, { flush: 'sync', immediate: true })

/** The person opens the question that waits for them to stop typing. */
export function openQuestion(): void {
  setCalm(false)
}

/** The shown question of `queue` when a dialog shows it now, from that queue's list. */
export function shownDialog<T extends Any>(queue: Queue, list: readonly T[]): T | null {
  if (turn.queue !== queue || turn.place !== 'modal' || turn.calm) return null
  return list.find((q) => turnKey(queue, q) === turn.key) ?? null
}

/** The shown question of ssh or su, in its dialog or on its tab. */
const shownSsh = computed<Question | null>(() => (turn.queue === 'ssh' ? (services.prompts.questions.find((q) => turnKey('ssh', q) === turn.key) ?? null) : null))

/** The first question that waits on a tab the person is not looking at, while no other question of ssh is shown: the tab is
 *  marked, and a notification offers it (PasswordDialog.vue). It stays on its tab with what was typed into it. */
export const awayQuestion = computed<Question | null>(() => {
  if (shownSsh.value || sshLink.questions.length || app.state?.screen !== 'workspace') return null
  return services.prompts.questions.find((q) => placeOfSsh(q) === 'away') ?? null
})

/** The question of ssh on `tab`: the shown one, or the one that waits there while the person looks elsewhere. */
export function questionOn(tab: Tab): Question | null {
  const q = shownSsh.value ? (turn.place === tab.key ? shownSsh.value : null) : awayQuestion.value
  return q && tabOfAsker(q) === tab ? q : null
}

/** The question on `tab` leaves the keyboard to the terminal for now. */
export const calmOn = (tab: Tab): boolean => turn.calm && turn.place === tab.key

/**
 * A question is shown as a dialog of its own. The Connect dialog and the host picker step aside meanwhile (`modal-under`),
 * so there is one dialog at a time, and come back with what was typed.
 */
export const questionCovers = computed(() => (turn.key !== null && turn.place === 'modal' && !turn.calm) || (hold.active && !hold.ending && hold.what === 'question'))

/** Runs `then` once no question, and no rest of the keyboard after one, covers the dialog that stepped aside: until then nothing
 *  in it can take the keyboard. */
export function whenUncovered(then: () => void): void {
  if (!questionCovers.value) return then()
  const stop = watch(
    questionCovers,
    (covers) => {
      if (covers) return
      void nextTick(stop)
      then()
    },
    { flush: 'post' },
  )
}

/** How many questions wait after the shown one; those on other tabs are marked there. */
export const waitingQuestions = computed(() => {
  const all = asked.value.filter((a) => a.place !== 'away').length
  return Math.max(0, hold.active ? all : all - 1)
})

// ---- a question that waits for the person to stop typing

/** A dialog's question is waiting (one on the session's tab is shown there). */
export const waitsCalmly = computed(() => turn.calm && turn.place === 'modal')

/** What waits, in words: the kind of the question, and the session, server or site it is about. */
export function calmWords(t: ComposerTranslation, te: (key: string) => boolean): { title: string; about: string } {
  const find = <T extends Any>(queue: Queue, list: readonly T[]) => list.find((q) => turnKey(queue, q) === turn.key)
  const kind = (base: string, k: string) => (te(`${base}.${k}`) ? t(`${base}.${k}`) : t('prompt.kind.other'))
  if (turn.queue === 'link') {
    const q = find('link', sshLink.questions)
    return { title: kind('sshLink.kind', q?.kind ?? ''), about: q?.purpose ?? '' }
  }
  if (turn.queue === 'core') return { title: t('cores.question.short'), about: '' }
  if (turn.queue === 'rdp') {
    const q = find('rdp', services.rdpPrompts)
    return { title: kind('rdp.prompt.kind', q?.kind ?? ''), about: q?.target ?? '' }
  }
  if (turn.queue === 'vnc') {
    const q = find('vnc', services.vncPrompts)
    return { title: kind('vnc.prompt.kind', q?.kind ?? ''), about: q?.target ?? '' }
  }
  if (turn.queue === 'console') {
    const q = find('console', services.consolePrompts)
    return { title: kind('console.prompt.kind', q?.kind ?? ''), about: q?.target ?? '' }
  }
  if (turn.queue === 'web') {
    const q = find('web', services.webPrompts)
    const k = q?.kind === 'secret' ? (q.secret_kind === 'one-time-code' ? 'code' : 'password') : q?.kind === 'file_chooser' ? (q.multiple ? 'files' : 'file') : (q?.kind ?? '')
    return { title: kind('web.prompt.kind', k), about: q?.origin ?? '' }
  }
  const q = find('ssh', services.prompts.questions)
  return { title: kind('prompt.kind', q?.kind ?? ''), about: q?.session ?? '' }
}

const TOAST = 'question-waits'

/** The open dialogs that say at their top that a question waits (ui/ModalDialog.vue): the notification beside them would say it twice. */
export const calmInDialog = ref(0)

/** Offers a waiting question in a notification; called once, as the window starts (App.vue). */
export function offerWaiting(t: ComposerTranslation, te: (key: string) => boolean): void {
  watch(
    () => (waitsCalmly.value && !calmInDialog.value ? turn.key : null),
    (key) => {
      if (!key) return withdraw(TOAST)
      const w = calmWords(t, te)
      notify(
        {
          key: TOAST,
          tone: 'info',
          icon: 'question',
          title: t('prompt.calm.title', { kind: w.title }),
          text: w.about || undefined,
          from: t('prompt.calm.how'),
          testid: 'toast-question',
          action: { label: t('prompt.calm.open'), testid: 'question-open', run: openQuestion },
        },
        'assertive',
      )
    },
    { immediate: true },
  )
}
