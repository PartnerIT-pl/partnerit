// The view of an RDP session's PowerShell without its page and its core (powershell-session.ts, PowerShellPanel.vue): what
// the pages of commands add up to, the person's earlier commands, how much of a long text is shown, and the password's way
// out of its field. No imports but types, so scripts/check-powershell-log.mjs runs this file under Node.
import type { PowerShellEntry, PowerShellPage } from './api'

/** The most commands the core keeps of a session, and the page. */
export const MAX_COMMANDS = 200

export interface CommandLog {
  /** Oldest to newest. */
  entries: PowerShellEntry[]
  /** What to ask after. */
  next: number
  /** There are older commands than the first one here, or there were. */
  earlier: boolean
}

/** The first page: the newest commands. */
export const firstPage = (p: PowerShellPage): CommandLog => ({ entries: [...p.entries].sort((a, b) => a.number - b.number), next: p.next, earlier: p.earlier })

/**
 * What changed after `log.next`: an entry takes the place of the one with its number, a new one its place by number. Null
 * when the answer is about another session of the same name, which counts from the start again: everything is read anew.
 */
export function laterPage(log: CommandLog, p: Pick<PowerShellPage, 'entries' | 'next'>): CommandLog | null {
  if (p.next < log.next) return null
  const byNumber = new Map(log.entries.map((e) => [e.number, e]))
  for (const e of p.entries) {
    const known = byNumber.get(e.number)
    if (known && known.job !== e.job) return null
    // Changed, but older than what is shown: it stays away, as the others of its time.
    if (!known && log.earlier && log.entries.length > 0 && e.number < log.entries[0].number) continue
    byNumber.set(e.number, e)
  }
  const all = [...byNumber.values()].sort((a, b) => a.number - b.number)
  const entries = all.slice(-MAX_COMMANDS)
  return { entries, next: p.next, earlier: log.earlier || entries.length < all.length }
}

/** Whether `page`, the newest commands, is of the session `log` was read from: they share a command. */
export function sameSession(log: CommandLog, page: CommandLog): boolean {
  const jobs = new Map(log.entries.map((e) => [e.number, e.job]))
  return page.entries.some((e) => jobs.get(e.number) === e.job)
}

/**
 * All commands the core keeps, added to those of `log`. One answer of the core holds a bounded amount of text, whatever
 * number of commands is asked for, so it is read from the first change on in as many pages as it takes. Null when the
 * answers are about another session of the same name.
 */
export async function wholeLog(log: CommandLog, ask: (after: number) => Promise<PowerShellPage>): Promise<CommandLog | null> {
  let read: CommandLog = { entries: [], next: 0, earlier: false }
  for (let more = true; more; ) {
    const p = await ask(read.next)
    const next = laterPage(read, p)
    if (!next) return null
    more = p.more && next.next > read.next
    read = next
  }
  const all = laterPage({ ...log, earlier: false }, read)
  // The core counts the listed commands from 1 on: with the first one here none is missing before it.
  return all && { ...all, earlier: all.entries.length > 0 && all.entries[0].number > 1 }
}

/** The refusals that end when the person takes control. */
const WITHOUT_CONTROL = ['not_paused', 'session_handing_over', 'session_handed_over']
export const refusedWithoutControl = (problem: { data?: Record<string, unknown> | null } | null): boolean => WITHOUT_CONTROL.includes(String(problem?.data?.kind))

/** Commands of `log` that wait for the one that runs. */
export const waitingCount = (log: Pick<CommandLog, 'entries'>): number => log.entries.filter((e) => e.state === 'waiting').length

/**
 * The person's own commands of one view, for the arrow keys: in memory only, gone with the tab. What stood on the command
 * line before the first step back comes again after the last step forward.
 */
export class CommandHistory {
  private list: string[] = []
  private at = 0
  private draft = ''

  add(command: string): void {
    if (this.list[this.list.length - 1] !== command) this.list.push(command)
    if (this.list.length > MAX_COMMANDS) this.list.shift()
    this.reset()
  }
  /** The person changed the line: the next step back starts at the newest command. */
  reset(): void {
    this.at = this.list.length
    this.draft = ''
  }
  older(line: string): string | null {
    if (this.at === 0) return null
    if (this.at === this.list.length) this.draft = line
    return this.list[--this.at]
  }
  newer(): string | null {
    if (this.at >= this.list.length) return null
    return ++this.at === this.list.length ? this.draft : this.list[this.at]
  }
  get size(): number {
    return this.list.length
  }
}

/** Whether an arrow key leaves the text: Up in its first line, Down in its last. Inside the text it moves the caret. */
export function leavesText(text: string, start: number, end: number, key: 'ArrowUp' | 'ArrowDown'): boolean {
  if (start !== end) return false
  return key === 'ArrowUp' ? !text.slice(0, start).includes('\n') : !text.slice(end).includes('\n')
}

/** The most characters of a folded text: one line without an end can fill many screens. */
const FOLDED_CHARACTERS = 6000

/** The first `lines` lines of a text, and how many lines it has; the empty last line does not count. */
export function firstLines(text: string, lines: number): { text: string; total: number; cut: boolean } {
  const whole = text.replace(/(\r?\n)+$/, '')
  const all = whole.split('\n')
  // A few lines more than the limit are shown: a button that opens two lines helps nobody.
  const head = all.length <= lines + 4 ? whole : all.slice(0, lines).join('\n').replace(/\r$/, '')
  // Not between the two halves of one character.
  const short = head.length > FOLDED_CHARACTERS ? head.slice(0, FOLDED_CHARACTERS).replace(/[\uD800-\uDBFF]$/, '') : head
  return { text: short, total: all.length, cut: short.length < whole.length }
}

/** Takes the password out of its field: from here on the value is only in what is returned. */
export function takeSecret(field: { value: string }): string {
  const value = field.value
  field.value = ''
  return value
}

/** The field is empty before the core is asked, so whatever becomes of the call, nothing of the value is left on the page. */
export async function sendSecret<T>(field: { value: string }, send: (value: string) => Promise<T>): Promise<T> {
  return send(takeSecret(field))
}

/** The name as the core takes it: without the `$` people write before it. */
export const variableName = (typed: string): string => typed.trim().replace(/^\$/, '')
/** The form of a name; the names PowerShell keeps for itself only the core knows (`bad_variable`). */
export const variableForm = (name: string): boolean => /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(name)

/** Why a password was not set (`password_not_set`): the core's English sentences (crates/rdp-tools/src/powershell.rs), known
 *  by how they start, and the key of the page's own words; the check compares them with the source. */
export const NOT_SET: [string, string][] = [
  ['PowerShell did not take the request', 'notTaken'],
  ['PowerShell did not answer in time', 'noAnswer'],
  ['PowerShell could not make a key', 'noKey'],
  ['PowerShell was started anew meanwhile', 'replaced'],
  ['PowerShell could not decrypt it', 'notDecrypted'],
]
export const notSetReason = (detail: string): string | null => NOT_SET.find(([start]) => detail.includes(start))?.[1] ?? null
