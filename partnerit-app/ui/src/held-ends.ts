// What became of a held command that stopped waiting without this person's decision: nobody answered in time, its agent
// ended, the session changed after the approval, another window decided, or the decision came too late. One notification
// says it and stays until it is closed. Several ends share it, so a closing agent with five held commands does not cover
// the window. The panel has no list of them: it shows what waits for a decision, and the past is in the audit, where the
// notification leads.
// A hold that the same call replaced by a new one is no such end: the new question stands in its place and says it all. Only a
// decision that the person had just sent on the old one is answered: it did not count, and the new question waits for it.
// The page is told of every hold that ended in the last hour, also after a start or a new link (services.ts
// `endedHolds`). Only one it has shown waiting is news.
import { watch } from 'vue'
import { shownCore, type HoldOrigin, type SessionHolder } from './api'
import { coreTag, itemKey } from './cores'
import { notify, toasts } from './notify'
import { showView } from './panels'
import { plain } from './excerpt-lines'
import { menuLine } from './held-menu'
import { askerWords } from './person-text'
import { cameTooLate, services, type EndedHold } from './services'
import { holdEndText, originLine } from './text'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

const KEY = 'hold-ends'
/** The commands listed in one notification; the rest is a number. */
const LISTED = 3

/** The start of a command on one line, its characters that are not seen as their codes. */
export const shortCommand = (command: string): string =>
  (command.length > 160 ? `${command.slice(0, 160)}…` : command).split(/\r?\n/).map(plain).join(' ⏎ ')

const agentOf = (t: T, h: { asker: SessionHolder | null; core?: string }): string => (h.asker ? askerWords(t, h.asker, h.core) : t('approvals.agentUnknown'))

/** Who asked and where the command runs: "Claude Code, tab 2 · admin@web01:22", with the core when things name theirs. */
export function holdFrom(t: T, h: { asker: SessionHolder | null; origin: HoldOrigin; core?: string }): string {
  const core = coreTag(t, h.core)
  return [agentOf(t, h), originLine(t, h.origin), core && t('cores.tag.line', { core })].filter(Boolean).join(' · ')
}

/** The holds this page has shown waiting, and what was said of their end. Approval ids are never used twice. */
const shown = new Set<string>()
const told = new Map<string, string>()
/** The ends in the notification on screen, the latest first. */
let ends: EndedHold[] = []

const keyOf = (h: EndedHold): string => itemKey(h.core, h.id)

/** The person decided here and the decision counted. An approval withdrawn since is not that: the command did not run. */
const ownDecision = (h: EndedHold): boolean => h.decided !== null && !cameTooLate(h) && h.state !== 'withdrawn'

function say(t: T, te: Te): void {
  const how = (h: EndedHold): string => (cameTooLate(h) ? t('approvals.ended.lateHow', { how: holdEndText(t, te, h) }) : holdEndText(t, te, h))
  const [last, ...others] = ends
  const ranElsewhere = (h: EndedHold): boolean => h.state === 'approved'
  // The audit shows the records of the core in use: no way there for a command of another core.
  const here = ends.every((h) => (h.core ?? null) === shownCore())
  const conversation = ends.every((h) => h.conversation === last.conversation) ? (last.conversation ?? undefined) : undefined
  notify(
    {
      key: KEY,
      tone: ends.every(ranElsewhere) ? 'info' : 'warning',
      icon: 'shield',
      testid: 'toast-hold-ended',
      ...(others.length
        ? {
            title: t('approvals.ended.several', { n: ends.length }),
            items: ends.slice(0, LISTED).map((h) => ({ text: [how(h), agentOf(t, h), h.menu && menuLine(t, h.menu, shortCommand(h.command))].filter(Boolean).join(' · '), ...(h.menu ? {} : { code: shortCommand(h.command) }) })),
            more: ends.length > LISTED ? t('approvals.more', { n: ends.length - LISTED }) : undefined,
          }
        : {
            title: t(cameTooLate(last) ? 'approvals.ended.late' : ranElsewhere(last) ? 'approvals.ended.ran' : 'approvals.ended.notRun'),
            text: holdEndText(t, te, last),
            from: holdFrom(t, last),
            items: [last.menu ? { text: menuLine(t, last.menu, shortCommand(last.command)) } : { code: shortCommand(last.command) }],
          }),
      action: here ? { label: t('approvals.ended.audit'), run: () => showView('audit', { conversation }), testid: 'toast-hold-audit' } : undefined,
    },
    // The person has just pressed a button that did nothing: said at once.
    cameTooLate(last) ? 'assertive' : 'polite',
  )
}

/** Starts the notifications; called once in the workspace's setup. */
export function watchHoldEnds(t: T, te: Te): void {
  watch(
    () => [services.holds.map((h) => itemKey(h.view.core, h.view.id)).join(), services.endedHolds.map((h) => `${keyOf(h)} ${h.state} ${h.decided}`).join()],
    () => {
      for (const h of services.holds) shown.add(itemKey(h.view.core, h.view.id))
      const news = services.endedHolds.filter((h) => {
        const what = `${h.state} ${cameTooLate(h)}`
        if (!shown.has(keyOf(h)) || ownDecision(h) || (h.reason === 'replaced' && !cameTooLate(h)) || told.get(keyOf(h)) === what) return false
        told.set(keyOf(h), what)
        return true
      })
      if (!news.length) return
      // The notification was closed, or its button pressed: what it said is over.
      if (!toasts.some((x) => x.key === KEY)) ends = []
      const now = new Set(news.map(keyOf))
      ends = [...news, ...ends.filter((h) => !now.has(keyOf(h)))]
      say(t, te)
    },
    { immediate: true },
  )
}
