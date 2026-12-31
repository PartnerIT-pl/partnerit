// The words of the facts in the Systems view (kb-facts.ts has their order and groups): what a key is called, and how a value
// reads. A key the catalogues do not know has no name; it is shown as it is, as code. A value is a server's or an agent's
// own text and is never translated; the few words PartnerIT's collectors write themselves ("none", "running") are, for the
// keys they write them to. Every value goes to the page as text, never as markup.
import type { AgentFact, CollectedFact, FactValue } from './kb-api'
import { FAMILIES, placeOf, type FamilyRow } from './kb-facts'
import { protocolName } from './access-text'
import { collectorName, isClearedAccess, keyOf, shortId, when } from './kb-text'
import { decimal } from './datetime'
import { formatSize } from './text'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

export interface ValuePart {
  text: string
  /** The marker of a detected secret, set apart from the value around it. */
  marker: boolean
}

const MARKER = /(\[REDACTED:[^\]\s]*\])/g

/** A text in parts, with the markers of detected secrets apart: a fact's value, a note (KbMarkedText.vue). */
export const markedParts = (text: string): ValuePart[] =>
  text
    .split(MARKER)
    .filter(Boolean)
    .map((part) => ({ text: part, marker: part.startsWith('[REDACTED:') }))

/** What the core puts at the end of a value it cut (`TRUNCATED_MARK` in crates/kb/src/model.rs). */
const TRUNCATED = '…[truncated]'
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/

/** The key without its place (`svc[nginx].state` is `svc.state`), for the words of a collector. */
const slotOf = (key: string) => {
  const at = placeOf(key)
  return at.field ? `${at.base}.${at.field}` : at.base
}

/** The words PartnerIT's own collectors write into a value, by the slot they write them to. */
const OWN_WORDS: Record<string, Record<string, string>> = {
  'virt.type': { none: 'none', 'hypervisor present': 'hypervisor' },
  'firewall.tools': { none: 'none' },
  'firewall.active_services': { none: 'none' },
  'firewall.loaded_modules': { none: 'none' },
  'pkg.manager': { 'Windows installer registry': 'installerRegistry' },
  'svc.state': { running: 'running', stopped: 'stopped', paused: 'paused' },
  'container.state': { running: 'running', exited: 'exited', created: 'created', paused: 'paused', restarting: 'restarting', dead: 'dead' },
  'ns.workload': { 'unknown image': 'unknownImage' },
  'ns.host': { 'no service': 'noService' },
  'ns.gitops': { unknown: 'unknown' },
}

export function factText(t: T, te: Te) {
  const known = (key: string, named?: Record<string, unknown>) => (te(key) ? t(key, named) : null)

  /** The name of a key that stands alone; null for one the page does not know. */
  const scalarLabel = (key: string) => known(`kb.fact.label.${keyOf(key)}`)
  const familyTitle = (base: string) => t(`kb.fact.family.${keyOf(base)}.title`)
  const indexLabel = (base: string) => t(`kb.fact.family.${keyOf(base)}.index`)
  /** The name of a field of a table or of a way in; null for one the page does not know. */
  const fieldLabel = (base: string, field: string) =>
    known(`kb.fact.family.${keyOf(base)}.${field || 'value'}`) ?? known(`kb.fact.field.${field}`) ?? known(`connect.field.${field}`)

  /** A way in as the page above calls it: "SSH, 22"; a context or a profile by its own name. */
  function entryName(base: string, index: string, row?: FamilyRow): string {
    const protocol = base.slice('access.'.length)
    const own = row?.cells.context?.value ?? row?.cells.profile?.value
    if (protocol === 'k8s') return t('kb.fact.way.k8s', { name: String(own ?? index) })
    if (protocol === 'cloud') return t('kb.fact.way.cloud', { name: String(own ?? index) })
    return t('kb.fact.way.of', { protocol: protocolName(t, protocol), id: index })
  }

  const subjectName = (subject: string) => known(`kb.facts.subject.${subject}`) ?? subject

  /** What an agent's or a person's fact is about in words; null when only its key says it. */
  function label(f: Pick<AgentFact, 'key' | 'subject'>): string | null {
    const at = placeOf(f.key)
    if (at.index === null) {
      const name = scalarLabel(f.key)
      if (name) return name
      // An agent's key that only repeats the subject ("os") says nothing beside its name.
      return f.subject && f.key === f.subject ? subjectName(f.subject) : null
    }
    if (at.base.startsWith('access.')) return [entryName(at.base, at.index), fieldLabel(at.base, at.field) ?? at.field].join(', ')
    if (!Object.hasOwn(FAMILIES, at.base)) return null
    return [`${indexLabel(at.base)} ${at.index}`, fieldLabel(at.base, at.field) ?? at.field].filter(Boolean).join(', ')
  }

  /** One text of a value: a word of PartnerIT's own in the reader's language, the core's mark of a cut value too. */
  function word(key: string, text: string): string {
    const slot = slotOf(key)
    const own = OWN_WORDS[slot]
    if (own && Object.hasOwn(own, text)) return t(`kb.fact.value.${own[text]}`)
    if (TIME.test(text)) return when(text)
    if (slot === 'updates.source' && text.endsWith(' cache')) return t('kb.fact.value.cache', { name: text.slice(0, -' cache'.length) })
    if (slot === 'k8s.storageclass') return text.replace(/, (default|expandable)(?=,|$)/g, (_, w: string) => `, ${t(`kb.fact.value.${w}`)}`)
    if (slot === 'access.cloud.login') return known(`targets.login.${text}`) ?? text
    return text.endsWith(TRUNCATED) ? `${text.slice(0, -TRUNCATED.length)}…[${t('kb.fact.value.truncated')}]` : text
  }

  /** A value as it reads: sizes, shares and counts in the interface's numbers, yes and no as words, a list by commas. */
  function value(key: string, v: FactValue): string {
    if (typeof v === 'boolean') return t(v ? 'kb.facts.yes' : 'kb.facts.no')
    if (typeof v === 'number') {
      if (key.endsWith('_bytes')) return formatSize(v)
      if (key.endsWith('use_percent')) return `${v}%`
      return /count$/.test(key) ? decimal(v, 0) : String(v)
    }
    if (isClearedAccess(key, v)) return t('kb.facts.cleared')
    return Array.isArray(v) ? v.map((x) => word(key, x)).join(', ') : word(key, v)
  }

  /** A value in parts, with the markers of detected secrets apart. */
  const parts = (key: string, v: FactValue): ValuePart[] => markedParts(value(key, v))

  /** What a collector is called; a connection PartnerIT made is no collector, but its facts say what it used. */
  function sourceName(id: string): string {
    if (id.startsWith('connection.')) return t('kb.fact.source.connection', { channel: protocolName(t, id.slice('connection.'.length)) })
    return known(`targets.collector.${keyOf(id)}`) ?? collectorName(t, te, { id, platform: '', purpose: '', privileged: false })
  }

  const imported = (o: NonNullable<CollectedFact['origin']>) =>
    o.device ? t('kb.facts.importedFrom', { device: shortId(o.device), time: when(o.imported_at) }) : t('kb.facts.imported', { time: when(o.imported_at) })

  /** Everything of a fact a filter looks in. */
  function searchText(f: CollectedFact | AgentFact): string {
    const at = placeOf(f.key)
    const family = at.index !== null && Object.hasOwn(FAMILIES, at.base) ? familyTitle(at.base) : null
    const names = 'collector' in f ? [family, label({ key: f.key, subject: '' })] : [label(f), subjectName(f.subject)]
    return [f.key, ...names, value(f.key, f.value)].filter(Boolean).join(' ')
  }

  return { scalarLabel, familyTitle, indexLabel, fieldLabel, entryName, subjectName, label, value, parts, sourceName, imported, searchText }
}
export type FactText = ReturnType<typeof factText>

/** The files a collector reads instead of running a command ("reads ~/.aws/config (…); no command"); null for a command. */
export function filesRead(command: string): string[] | null {
  if (!/^reads .*; no command$/s.test(command)) return null
  return command.replace(/\([^)]*\)/g, ' ').match(/[^\s;,]*\/[^\s;,]*/g) ?? []
}

/** A key in pieces that a line may break after, so a narrow column never splits a word of it. */
export const keyParts = (key: string) => key.match(/[^._/]*[._/]?/g)!.filter(Boolean)
