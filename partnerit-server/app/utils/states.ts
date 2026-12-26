// How a state is drawn: a tone and an icon. The words come from the catalogues (`<group>.<value>`); a state is always
// its words with the icon, and the tone only supports them. A value the pages do not know is drawn neutral, as itself.
import type { IconName } from './icons'

export type Tone = 'neutral' | 'info' | 'success' | 'warning' | 'danger'

export interface Look {
  tone: Tone
  icon: IconName
}

const look = (tone: Tone, icon: IconName): Look => ({ tone, icon })

const LOOKS: Record<string, Record<string, Look>> = {
  // An incident: open waits for a decision; confirmed is a real leak; dismissed is not one; rejected was refused by the intake.
  incidentState: {
    open: look('warning', 'circle-dot'),
    confirmed: look('danger', 'alert'),
    dismissed: look('neutral', 'minus-circle'),
    rejected: look('neutral', 'ban'),
  },
  // Did the secret reach the model, the host, the disk.
  reach: {
    yes: look('danger', 'alert'),
    no: look('neutral', 'x-circle'),
    unknown: look('warning', 'question'),
  },
  outcome: {
    ok: look('success', 'check-circle'),
    error: look('danger', 'x-circle'),
    refused: look('warning', 'ban'),
    approved: look('success', 'check-circle'),
    cancelled: look('neutral', 'minus-circle'),
    timed_out: look('warning', 'clock'),
    // A tool call that has not done its work yet and did not fail: held for the user's approval, a job still running,
    // a login waiting for the user (the window's `outcome.status: pending`, since job-mltw).
    pending: look('info', 'clock'),
  },
  flagKind: {
    conflict: look('warning', 'conflict'),
    chain_break: look('danger', 'link-break'),
    secret_suspected: look('danger', 'shield'),
  },
  issueStatus: {
    open: look('info', 'circle'),
    in_progress: look('warning', 'circle-dot'),
    blocked: look('danger', 'ban'),
    deferred: look('neutral', 'clock'),
    closed: look('success', 'check-circle'),
  },
  userState: {
    active: look('success', 'check-circle'),
    pending: look('warning', 'clock'),
    banned: look('danger', 'ban'),
  },
  deviceState: {
    active: look('success', 'check-circle'),
    revoked: look('neutral', 'ban'),
  },
  windowKeyState: {
    active: look('success', 'check-circle'),
    revoked: look('neutral', 'ban'),
  },
  chain: {
    intact: look('success', 'link'),
    broken: look('danger', 'link-break'),
  },
  // The login of a core to a cluster or an account, as it was at the last check.
  bindingState: {
    ok: look('success', 'check-circle'),
    login_expired: look('warning', 'clock'),
    unreachable: look('warning', 'x-circle'),
    moved: look('danger', 'alert'),
    ambiguous: look('warning', 'question'),
    needs_person: look('warning', 'user'),
    tool_missing: look('warning', 'minus-circle'),
    failed: look('warning', 'alert'),
  },
  recordIdentity: {
    confirmed: look('success', 'check-circle'),
    not_confirmed: look('warning', 'question'),
  },
  confidence: {
    read: look('neutral', 'check'),
    to_confirm: look('warning', 'question'),
  },
}

const UNKNOWN = look('neutral', 'circle')

export function lookOf(group: string, value: string | null | undefined): Look {
  return (value && LOOKS[group]?.[value]) || UNKNOWN
}

/** The rules of an incident that is not a detection: the output was too large for the application to check, or could not be read. */
export const UNCHECKED_RULES: readonly string[] = ['hook.unchecked.too-large', 'hook.unchecked.unreadable']
export const isUnchecked = (row: { rule?: string | null; secret_type?: string | null }): boolean => UNCHECKED_RULES.includes(row.rule ?? '') || row.secret_type === 'unchecked'

/** The catalogue keys that say why the output was not checked, by the rule; a rule of a later version gets the general words. */
export const uncheckedTexts = (rule: string | null | undefined): { title: string; text: string } =>
  rule === 'hook.unchecked.too-large' ? { title: 'incidents.uncheckedLarge', text: 'incidents.uncheckedLargeText' }
  : rule === 'hook.unchecked.unreadable' ? { title: 'incidents.uncheckedUnread', text: 'incidents.uncheckedUnreadText' }
  : { title: 'incidents.unchecked', text: 'incidents.uncheckedText' }

/**
 * An incident that may stand for several secrets. The application records 100 different secrets of one text one by one and all
 * the others as one incident (partnerit-app/crates/secrets/src/sink.rs, `HitGroups`). The record has no mark of its own: it has no
 * excerpt for `too_many`, no subject, and at least two occurrences. One of the first 100 that was found twice looks the same,
 * so the page says "may".
 */
export const mayBeTheRest = (row: { excerpt_missing?: string | null; subject?: unknown; occurrences?: number | null }): boolean =>
  row.excerpt_missing === 'too_many' && !row.subject && (row.occurrences ?? 1) > 1

/** What an incident's `format` tells a person: null for `unknown` and for incidents without the check, which say nothing. */
export const formatHint = (format: string | null | undefined): 'valid' | 'invalid' | 'expired' | null =>
  format === 'valid' || format === 'invalid' || format === 'expired' ? format : null

/** The identifier under which the applications keep hosts that are not placed in a system yet. */
export const UNASSIGNED_SYSTEM = '00000000-0000-0000-0000-000000000000'

/**
 * A web session has no machine: the application writes the origin of the page ("https://panel.example.test") as the
 * system and the host of its records and incidents. Such a value is shown as the origin, marked as a page, not as an
 * identifier of a registry entry.
 */
export const isOrigin = (value: string | null | undefined): value is string => typeof value === 'string' && /^https?:\/\/[^\s/?#]+$/i.test(value)

/** What an incident is called in a list, a heading and the title of a tab: the kind of secret, or what else it stands for. */
export const incidentWords = (row: { state?: string | null; rule?: string | null; secret_type?: string | null }, t: (key: string) => string, label: (group: string, value: string) => string): string =>
  row.state === 'rejected' ? t('incidents.nameRefused') : isUnchecked(row) ? t('incidents.nameUnchecked') : row.secret_type ? label('secretType', row.secret_type) : t('incidents.nameOther')
