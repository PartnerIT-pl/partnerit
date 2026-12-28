// What a session or an agent is called in its card, its tab and the questions about it.
//
// A session is titled with its machine's name. Two machines may have one name (clones), and a name may say nothing of
// the machine the person typed (an IP address, another DNS name). Then the address of the connection stands beside the
// name, everywhere the session is named.
import type { SessionRow } from './api'

type T = (key: string, named?: Record<string, unknown>) => string

/** The address the session is connected to, without the account and the port; null where the row has none of its own. */
export function addressOf(s: SessionRow): string | null {
  if (s.kind === 'web' || s.kind === 'tunnel' || s.console?.interface === 'serial') return null
  // Through a tunnel the target is an address behind the SSH host (mostly localhost): the SSH host is the machine.
  const target = (s.vnc?.tunnelled && s.vnc.via) || s.target
  const at = target.slice(target.lastIndexOf('@') + 1)
  return (/^\[([^\]]+)\]/.exec(at)?.[1] ?? (at.split(':').length > 2 ? at : at.replace(/:\d+$/, ''))) || null
}

const plain = (name: string) => name.toLowerCase().replace(/\.$/, '')
const isIp = (name: string) => /^[\d.]+$/.test(name) || name.includes(':')

/** The machine in a session's title: a VNC server may add its display and account ("build-01:1 (demo-admin)"). */
const machineOf = (s: SessionRow) => (s.kind === 'vnc' ? s.host.replace(/^([\w.-]+):\d+\b.*$/, '$1') : s.host)

/** The address plainly belongs to the name: the same, or one is the short form of the other (`web-01`, `web-01.example.test`). */
export function belongs(name: string, address: string): boolean {
  const [a, b] = [plain(name), plain(address)]
  if (a === b) return true
  if (isIp(a) || isIp(b)) return false
  const [short, long] = a.length < b.length ? [a, b] : [b, a]
  return !short.includes('.') && long.startsWith(`${short}.`)
}

/** The address to show beside the session's name, or null: it belongs to the name and no other session has that name. */
export function addressBeside(s: SessionRow, all: SessionRow[]): string | null {
  const address = addressOf(s)
  if (!address || s.host === address) return null
  const twin = all.some((x) => x.kind !== 'tunnel' && !(x.core === s.core && x.kind === s.kind && x.name === s.name) && plain(x.host) === plain(s.host))
  return twin || !belongs(machineOf(s), address) ? address : null
}

/** A session's name with that address: "web-01 (192.0.2.10)". */
export function namedWithAddress(name: string, s: SessionRow | undefined, all: SessionRow[]): string {
  const address = s ? addressBeside(s, all) : null
  return address && !plain(name).includes(plain(address)) ? `${name} (${address})` : name
}

/** An agent is called after the folder it was started in, then its CLI: "demo-site · Claude Code". */
export function agentTitle(t: T, cli: string, directory: string | null | undefined): string {
  const name = t(`agent.cli.${cli}`)
  const folder = directory?.split(/[\\/]/).filter(Boolean).pop()
  return folder ? t('agent.tabTitle', { name: folder, cli: name }) : name
}

/** The longest program title kept, in characters; the tab strip shortens it further and its tooltip has it whole. */
const TITLE_MAX = 80

/**
 * The title a program gives its terminal (OSC 0 or 2), fit to be shown: control, format and bidirectional characters
 * removed (a title must not reorder or hide the text around it), whitespace collapsed, the marks before the words
 * dropped (Claude Code puts a spinner or a star before its summary, which would make the tab flicker), cut to
 * `TITLE_MAX`. '' when nothing is left.
 */
export function cleanProgramTitle(raw: string): string {
  return cut(oneLine(raw).replace(/^[\p{So}\p{Sk}\p{Co} ]+/u, ''), TITLE_MAX)
}

/** The longest title taken from a program as it wrote it: its state can stand at the end of a long one. */
const RAW_MAX = 400
/** A program's title on one line and otherwise as it wrote it, for `withoutAgentState`. */
export const rawProgramTitle = (raw: string): string => cut(oneLine(raw), RAW_MAX)

/** The frames of the spinner of Codex and Grok. */
const FRAMES = '\u280B\u2819\u2839\u2838\u283C\u2834\u2826\u2827\u2807\u280F'
/** The part of a title that is its CLI's word for its state, whole: a task called "Working on login" is none. */
const CODEX_STATE = /^(?:\[ [!.] \] Action Required|Starting|Ready|Working|Waiting|Thinking)$/
const GROK_STATE = new RegExp(
  '^(?:' +
    [
      '\u26A0 Action Required',
      `[${FRAMES}]`,
      '\\d+s',
      'Waiting(?: for response\u2026| on task output\u2026| on tasks\u2026| for the agent to accept the prompt\u2026)?',
      'Thinking|Responding|Compacting|Running tool|Sleeping\u2026',
      'Running: .+',
      'Running (?:\\d+ )?\\S+ hooks?\u2026',
      '(?:.+ \\| )?Retrying \\(\\d+/\\d+\\)',
      '(?:Writing (?:subagent prompt|file|edit|command|workflow|feedback draft|image prompt|video prompt)|Updating todo list|(?:Preparing|Searching) .+?)(?: \\(\\d+\\))?\u2026',
    ].join('|') +
    ')$',
  'u',
)

/**
 * An agent's title without what its CLI says there of its state, since the tab has PartnerIT's own mark for it. Only the forms
 * the CLI is known to write go (read in their sources in December 2026), and only as a whole part between its separators.
 *
 * - Codex (`codex-rs/tui`, `status_surfaces.rs`): a spinner's frame between spaces, "[ ! ] Action Required" that blinks as "[ . ]", and one
 *   of five words, in parts joined with " | ".
 * - Grok (`xai-grok-pager`, `notifications/title.rs`): "\u26A0 Action Required" that blinks, a spinner's frame, what it is doing and for
 *   how long, in parts joined with " - ". What it runs may be described in free text with "\u2026" at the end; that part always comes
 *   straight after the spinner.
 * - Claude Code's sign before its title goes in `cleanProgramTitle`, for every program.
 * - Copilot CLI writes the title and what it is about to do ("Fix the login - Exploring the code - GitHub Copilot"): words about the
 *   work, not a state. OpenCode, Pi and Antigravity CLI write no state unless a person's own script or setting does; they stay.
 */
export function withoutAgentState(cli: string, title: string): string {
  if (cli === 'codex') {
    // The spinner, or the dot of a microphone that listens, stands between spaces in place of the separator.
    const parts = title.replace(new RegExp(`(?:^| )(?:\\u25CF|(?:\\u25CF )?[${FRAMES}])(?: |$)`, 'gu'), ' | ').split(' | ')
    return parts.map((part) => part.trim()).filter((part) => part && !CODEX_STATE.test(part)).join(' | ')
  }
  if (cli === 'grok') {
    const parts = title.split(' - ')
    return parts
      .filter((part, i) => {
        const afterSpinner = i > 0 && new RegExp(`^[${FRAMES}]$`, 'u').test(parts[i - 1])
        return !GROK_STATE.test(part) && !(afterSpinner && part.endsWith('\u2026'))
      })
      .join(' - ')
  }
  return title
}

/** One line of plain text: control, format and bidirectional characters removed, whitespace collapsed. */
const oneLine = (raw: string) =>
  raw
    .replace(/[\p{Cf}\p{Cs}]/gu, '')
    .replace(/[\p{Cc}\p{Zl}\p{Zp}\s]+/gu, ' ')
    .trim()
function cut(text: string, max: number): string {
  const chars = [...text]
  return chars.length > max ? `${chars.slice(0, max - 1).join('').trimEnd()}…` : text
}

/** The longest name a person may give a tab, in characters. */
export const TAB_NAME_MAX = 60

/** The name a person gives a tab, fit to be shown: as a program's title, but their own marks at its start stay. '' takes
 *  the tab back to its automatic name. */
export const cleanTabName = (raw: string): string => cut(oneLine(raw), TAB_NAME_MAX)

/** What the person left in the field of a tab's name, which started with `before`: null changes nothing (an automatic name
 *  that was only looked at stays automatic), '' takes the automatic name back. */
export function typedTabName(raw: string, before: string, automatic: string): string | null {
  if (raw === before) return null
  const name = cleanTabName(raw)
  return name === automatic ? '' : name
}

/** What an agent's tab takes from its program's title (`rawProgramTitle`): without the CLI's words for its state when PartnerIT
 *  shows a state of its own (`known`), else as it is, or the person would not learn of it at all. */
export const agentTitleText = (cli: string, raw: string, known: boolean): string => cleanProgramTitle(known ? withoutAgentState(cli, raw) : raw)

/** The program's title as the agent's name, or null when it has none or it says no more than the CLI's own name. */
export function agentProgramTitle(t: T, cli: string, title: string | null | undefined): string | null {
  if (!title) return null
  const plainTitle = title.toLowerCase()
  return plainTitle === cli.toLowerCase() || plainTitle === t(`agent.cli.${cli}`).toLowerCase() ? null : title
}
