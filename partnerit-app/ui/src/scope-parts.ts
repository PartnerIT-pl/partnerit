// The part of a cluster or an account that belongs to a system, in words: on its page (targets.ts `scopeText`) and in the
// audit's records of the same placement (AuditView.vue).

type T = (key: string, named?: Record<string, unknown>) => string
type Data = Record<string, unknown>

const names = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : [])
/** Tags as key=value; a record of the person's own change holds only their keys. */
const tagNames = (v: unknown): string[] => (v && typeof v === 'object' && !Array.isArray(v) ? Object.entries(v).map(([k, x]) => `${k}=${x}`) : names(v))

/** The parts that a scope names, joined; empty when it names none. */
export function scopeParts(t: T, d: Data): string {
  const part = (key: string, list: string[]) => (list.length ? [t(`targets.scope.${key}`, { names: list.join(', ') })] : [])
  return [...part('namespaces', names(d.namespaces)), ...part('resourceGroups', names(d.resource_groups)), ...part('regions', names(d.regions)), ...part('tags', tagNames(d.tags))].join('; ')
}

const PLACED = new Set(['kb_cluster_placed', 'kb_account_placed', 'kb_scope_extended', 'target_placed', 'target_scope_set'])

/** What of a cluster or an account a record put in a system, or what a person left in it; null for a record that is not about that. `about` is the kind
 *  of the record's cluster or account, `system` the name of the record's system, where the registry still knows them: a
 *  person's own placement names neither in its data. */
export function placedText(t: T, kind: string, d: Data, about: string | undefined, system: string | undefined): string | null {
  if (!PLACED.has(kind)) return null
  const of = typeof d.system === 'string' && d.system ? d.system : system
  const whole = about === 'cluster' ? t('targets.scope.wholeCluster') : about === 'cloud_account' ? t('targets.scope.wholeAccount') : t('audit.summary.wholeRecord')
  const parts = scopeParts(t, d) || whole
  if (!of) return parts
  const text = kind === 'kb_scope_extended' ? 'scopeExtended' : kind === 'target_scope_set' ? 'scopeSet' : 'placed'
  return t(`audit.summary.${text}`, { system: of, parts })
}
