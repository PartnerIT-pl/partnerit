// The PowerShell of an RDP session in words: its state for the sessions panel and the view, who ran a command, how a command
// stands, and what a refusal means and what to do next.
import type { ApiError, PowerShellBy, PowerShellEntry, PowerShellView } from './api'
import type { IconName } from './components/ui/Icon.vue'
import { decimal, logTime, timeOfDay } from './datetime'
import { holderWords } from './person-text'
import { notSetReason } from './powershell-log'
import { errorText } from './text'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

const STATE_ICON = { disabled: 'ban', not_started: 'circle', starting: 'refresh', idle: 'check', busy: 'clock', ended: 'power', not_answering: 'alert' } satisfies Record<PowerShellView['state'], IconName>
export const stateIcon = (v: PowerShellView): IconName => STATE_ICON[v.state] ?? 'dot'

/** The state in words that follow "PowerShell:". A busy one says since when and whose command keeps it. */
export function stateWords(t: T, v: PowerShellView, core: string | null | undefined): string {
  if (v.state === 'busy') {
    const time = timeOfDay(v.busy?.since_ms ?? v.since_ms)
    const by = v.busy?.by
    if (!by) return t('powershell.state.busy', { time })
    if (by.kind === 'person') return t('powershell.state.busyYou', { time })
    if (by.kind === 'application') return t('powershell.state.busyPartnerit', { time })
    const who = holderWords(t, by.agent, core)
    return v.busy?.label ? t('powershell.state.busyCollector', { time, who, label: v.busy.label }) : t('powershell.state.busyAgent', { time, who })
  }
  if (v.state === 'not_answering') return t('powershell.state.not_answering', { time: timeOfDay(v.since_ms) })
  return t(`powershell.state.${v.reason ?? v.state}`)
}

export const runs = (v: PowerShellView | null | undefined): boolean => v?.state === 'idle' || v?.state === 'busy'
/** A start can help: not when PowerShell is turned off or the server refused the drive it needs. */
export const canStart = (v: PowerShellView | null | undefined): boolean =>
  Boolean(v) && v!.state !== 'disabled' && v!.state !== 'starting' && v!.reason !== 'no_drive'

export function byWords(t: T, e: { by: PowerShellBy; label: string | null }, core: string | null | undefined): string {
  if (e.by.kind === 'person') return t('powershell.by.person')
  if (e.by.kind === 'application') return 'PartnerIT'
  const who = holderWords(t, e.by.agent, core)
  return e.label ? t('powershell.by.collector', { who, label: e.label }) : who
}

/** How long a command ran: "3.6 s", "2 min 5 s". */
function took(t: T, ms: number): string {
  if (ms < 60_000) return t('powershell.entry.seconds', { s: decimal(ms / 1000, 1) })
  const s = Math.round(ms / 1000)
  return t('powershell.entry.minutes', { m: Math.floor(s / 60), s: s % 60 })
}

export interface EntryWords {
  icon: IconName
  text: string
  /** Something the person may want to look at; said by the words and the icon first. */
  wrong: boolean
  time: string
}

export function entryWords(t: T, e: PowerShellEntry): EntryWords {
  const time = logTime(e.started_ms ?? e.at_ms)
  const say = (icon: IconName, key: string, named: Record<string, unknown> = {}, wrong = false): EntryWords => ({ icon, text: t(`powershell.entry.${key}`, named), wrong, time })
  const duration = e.started_ms !== null && e.ended_ms !== null ? took(t, Math.max(0, e.ended_ms - e.started_ms)) : null
  switch (e.state) {
    case 'waiting':
      return say('clock', 'waiting')
    case 'running':
      return say('refresh', 'running')
    case 'timed_out':
      return say('clock', e.ran ? 'timedOutRan' : 'timedOut', {}, true)
    case 'not_run':
      return say('ban', 'notRun', {}, true)
    case 'unknown':
      return say('question', 'unknown', {}, true)
  }
  if (e.kind === 'password') return e.exit_code ? say('alert', 'passwordNotSet', {}, true) : say('check', 'passwordSet')
  if (e.exit_code === null) return say('question', 'ended', {}, true)
  const wrong = e.exit_code !== 0
  return say(wrong ? 'alert' : 'check', duration ? 'exitTook' : 'exit', { code: e.exit_code, time: duration }, wrong)
}

/** What was refused or went wrong, and what to do next. */
export function powershellError(t: T, te: Te, e: ApiError): string {
  const data = (e.data && typeof e.data === 'object' ? e.data : {}) as Record<string, unknown>
  const kind = e.code === 'session_failed' ? String(data.kind ?? '') : ''
  if (kind === 'password_not_set') {
    const detail = String(data.detail ?? '')
    const why = notSetReason(detail)
    return why ? t(`powershell.error.password_not_set.${why}`) : t('powershell.error.password_not_set.other', { detail })
  }
  const key = `powershell.error.${kind}`
  return kind && te(key) ? t(key) : errorText(t, te, e)
}
