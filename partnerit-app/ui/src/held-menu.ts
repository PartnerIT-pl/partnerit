// What a held answer to a menu chooses. The key alone ("5", "Enter") tells nobody what is decided about, so wherever a held command
// is named the words of its entry are named with it. They were read from the screen of a server or a device: always shown as a quotation,
// never as PartnerIT's own statement, and with the characters that are not seen as codes (excerpt-lines.ts).
import { plain } from './excerpt-lines'

type T = (key: string, named?: Record<string, unknown>) => string

/** The core's field of a hold (`menu`), of its end and of the audit's records. */
export interface HeldMenu {
  /** How the input chooses: a number or a letter typed, the highlighted entry taken by Enter, or keys that pass several entries. */
  how: 'typed' | 'highlighted' | 'several'
  /** The key of a typed answer. */
  key: string | null
  /** The entry's words on the screen, redacted; null when they are not known (`unread`). With `several`: one of the entries. */
  words: string | null
  /** The words are the answer to this question on the screen ("Yes" to "Erase the disk?"). */
  question: string | null
  /** Why there are no words: they were not on the screen, or the agent may not see them (the menu is older than its access). */
  unread: 'not_on_screen' | 'hidden' | null
  /** The row of the session's screen, from 1, of a `hidden` entry. */
  row: number | null
  /** This choice's text among the hold's `risks` and the `labels` of its outcome, which the page leaves out there. */
  says: string
}

/** What is sent. On a device's console the held text also has this choice's sentence behind the keys, which the entry's words repeat. */
export function sentOf(m: HeldMenu, command: string): string {
  const at = m.says ? command.indexOf(` (${m.says.slice(0, 24)}`) : -1
  return at > 0 ? command.slice(0, at) : command
}

/** One line for a notification, the audit's list and a screen reader. `held`: the held text, already short. */
export function menuLine(t: T, m: HeldMenu, held: string): string {
  const command = sentOf(m, held)
  const cut = (s: string) => plain(s.length > 160 ? `${s.slice(0, 160)}…` : s)
  if (m.words === null) return t('approvals.menu.lineUnread', { command })
  const words = cut(m.words)
  if (m.how === 'several') return t('approvals.menu.lineSeveral', { words, command })
  return m.question === null ? t('approvals.menu.line', { words, command }) : t('approvals.menu.lineAnswer', { words, question: cut(m.question), command })
}

/** `data.menu` of an audit record; null when it is not one this window can read. */
export function menuOf(v: unknown): HeldMenu | null {
  const m = v as Partial<HeldMenu> | null | undefined
  if (!m || typeof m !== 'object' || typeof m.how !== 'string') return null
  const text = (x: unknown) => (typeof x === 'string' ? x : null)
  return { how: m.how, key: text(m.key), words: text(m.words), question: text(m.question), unread: m.unread ?? null, row: typeof m.row === 'number' ? m.row : null, says: text(m.says) ?? '' }
}
