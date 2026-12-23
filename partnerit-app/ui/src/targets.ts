// The Kubernetes clusters and cloud accounts of the Systems view (targets-api.ts has the commands and their rules). The
// registry keeps them in the same lists as hosts (kb.ts; a row's `kind` tells them apart), so where they are listed comes
// from there; this state adds what only they have: the contexts and profiles that reach them, their scope in a system,
// the production mark, and the contexts and profiles that are not linked yet.
//
// Reading the list contacts nothing. It is read with the view: once with a look at the configuration files when the view
// opens, and again after every reading of the registry's lists. Linking, checking and collecting contact the cluster or
// the account, each on the person's own press.
import { reactive, watch } from 'vue'
import { accessApi } from './access'
import { asApiError, type ApiError } from './api'
import { kb, reloadKb } from './kb'
import type { HostRow } from './kb-api'
import { targetsApi, type CheckAnswer, type CollectionReport, type LinkAnswer, type PlacementView, type Scope, type TargetDeleted, type TargetKind, type TargetRow, type TargetsView, type Way, type WayMeaning } from './targets-api'

export const targets = reactive({
  view: null as TargetsView | null,
  /** The list could not be read; the registry's lists are still shown. */
  problem: null as ApiError | null,
  loading: false,
  /** The record that is being contacted now, and how. */
  contacting: null as { record: string; what: 'check' | 'collect' } | null,
})

let generation = 0

/** Reads the list; with `discover` the configuration files are read first, offline. A slower older answer is dropped. */
export async function loadTargets(discover = false): Promise<void> {
  const mine = ++generation
  targets.loading = true
  try {
    const view = await targetsApi.list(null, discover)
    if (mine !== generation) return
    targets.view = view
    targets.problem = null
  } catch (e) {
    if (mine !== generation) return
    targets.problem = asApiError(e)
  } finally {
    if (mine === generation) targets.loading = false
  }
}

/** Follows the registry's lists while the view is open. Called once, by the view. */
export function followTargets(): void {
  watch(
    () => [kb.open, kb.loading] as const,
    ([open, loading], [was, before]) => {
      if (!kb.loaded && !loading && !open) {
        // The login ended, or another core was chosen.
        generation++
        Object.assign(targets, { view: null, problem: null, loading: false, contacting: null })
      }
      if (open && !was) void loadTargets(true)
      else if (open && before && !loading) void loadTargets()
    },
  )
}

export const isTarget = (h: HostRow | undefined | null): boolean => h?.kind === 'cluster' || h?.kind === 'cloud_account'
export const targetRow = (id: string | null | undefined): TargetRow | undefined => (id ? targets.view?.records.find((r) => r.record_id === id) : undefined)
export const placementIn = (row: TargetRow | undefined, systemId: string | null): PlacementView | undefined => row?.systems.find((p) => p.system.id === systemId)
/** The icon of a cluster and of an account, the same everywhere. */
export const targetIcon = (kind: string | undefined) => (kind === 'cloud_account' ? 'cloud' : 'cluster') as 'cloud' | 'cluster'

/** The record counts as production, as a whole or, under a system, in its part there. */
export const inProduction = (row: TargetRow | undefined, systemId: string | null = null): boolean => Boolean(row?.counts_as_production || placementIn(row, systemId)?.counts_as_production)

/** The first way whose state the person can do something about; else undefined. */
export const needsPerson = (row: TargetRow | undefined): Way | undefined => (row?.ways.some((w) => w.meaning === 'usable') ? undefined : row?.ways.find((w) => w.meaning !== 'usable' && w.meaning !== 'not_checked'))

/** Something is there to link, or could be: this core has the programs and their files. */
export const linkable = () => Boolean(targets.view && (targets.view.kube || targets.view.aws || targets.view.azure || targets.view.gcp || targets.view.contexts_free.length || targets.view.profiles_free.length || targets.view.problems.length))
/** This core has a program and the files of at least one kind of record. */
export const anyTool = () => Boolean(targets.view && (targets.view.kube || targets.view.aws || targets.view.azure || targets.view.gcp))

// ---- the providers of cloud accounts (job-n7uc, job-ip5j): AWS accounts, Azure subscriptions, Google Cloud projects

export type Provider = 'aws' | 'azure' | 'gcp'
/** The provider of a cloud account; an account the registry does not say it of is an AWS account (the first provider). */
export const providerOf = (row: Pick<TargetRow, 'provider'> | undefined | null): Provider => row?.provider ?? 'aws'
/** The program of a provider, as its commands start. */
export const PROVIDER_TOOL: Record<Provider, string> = { aws: 'aws', azure: 'az', gcp: 'gcloud' }
/** The record's kind in words: "Kubernetes cluster", "AWS account", "Azure subscription", "Google Cloud project". */
export function kindText(t: T, kind: string | undefined, provider: Provider | null | undefined = null): string {
  if (kind === 'cluster') return t('targets.kind.cluster')
  return t(`targets.kind.${provider ?? 'aws'}`)
}
/** The provider's name, for the texts that say whom PartnerIT contacts. */
export const cloudName = (t: T, provider: Provider | null | undefined) => t(`targets.cloud.${provider ?? 'aws'}`)
/** The text key's suffix of a record: `cluster`, `account` (AWS), `azure` (a subscription) or `gcp` (a project). */
export const textOf = (row: Pick<TargetRow, 'kind' | 'provider'>) => (row.kind === 'cluster' ? 'cluster' : row.provider === 'azure' || row.provider === 'gcp' ? row.provider : 'account')
export const freeCount = () => (targets.view?.contexts_free.length ?? 0) + (targets.view?.profiles_free.length ?? 0)

// ---- scope

type T = (key: string, named?: Record<string, unknown>) => string

/** The text key's part of a record's scope: `Cluster`, `Account` (AWS), `Azure` (a subscription) or `Gcp` (a Google Cloud project). */
export const scopeWord = (kind: TargetKind, provider: Provider | null | undefined): 'Cluster' | 'Account' | 'Azure' | 'Gcp' =>
  kind === 'cluster' ? 'Cluster' : provider === 'azure' ? 'Azure' : provider === 'gcp' ? 'Gcp' : 'Account'

/** The part of a record that belongs to a system, in words. */
export function scopeText(t: T, kind: TargetKind, p: PlacementView, provider: Provider | null | undefined = null): string {
  if (p.whole) return t(`targets.scope.whole${scopeWord(kind, provider)}`)
  const tags = Object.entries(p.tags).map(([k, v]) => `${k}=${v}`)
  const groups = p.resource_groups ?? []
  return [
    p.namespaces.length ? t('targets.scope.namespaces', { names: p.namespaces.join(', ') }) : '',
    groups.length ? t('targets.scope.resourceGroups', { names: groups.join(', ') }) : '',
    p.regions.length ? t('targets.scope.regions', { names: p.regions.join(', ') }) : '',
    tags.length ? t('targets.scope.tags', { names: tags.join(', ') }) : '',
  ]
    .filter(Boolean)
    .join('; ')
}

/** A scope as it is written in a form. The whole record is a choice of its own, never an empty field. */
export interface ScopeDraft {
  whole: boolean
  namespaces: string
  regions: string
  tags: string
  /** The resource groups of an Azure subscription, one value each (TokenField.vue). */
  groups: string[]
}
export const emptyScope = (): ScopeDraft => ({ whole: false, namespaces: '', regions: '', tags: '', groups: [] })
export const scopeDraft = (p: PlacementView): ScopeDraft => ({
  whole: p.whole,
  namespaces: p.namespaces.join(', '),
  regions: p.regions.join(', '),
  tags: Object.entries(p.tags).map(([k, v]) => `${k}=${v}`).join(', '),
  groups: [...(p.resource_groups ?? [])],
})

export type ScopeErrors = Partial<Record<'namespaces' | 'regions' | 'tags' | 'groups', string>>
const words = (s: string) => [...new Set(s.split(/[\s,;]+/).filter(Boolean))]
const WORD = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

/** The name of an Azure resource group, as the core checks it (partnerit-systems `PlacementScope`): 1 to 90 letters,
 *  digits and `_ - . ( )`, not ending in a dot. Letters and digits are those of any script, as Azure allows. */
export const RESOURCE_GROUP_RULE = /^(?=.{1,90}$)[\p{L}\p{N}_.()-]*[\p{L}\p{N}_()-]$/u
/** The most resource groups in one scope. */
export const MAX_RESOURCE_GROUPS = 16
/** Two names of one resource group: Azure does not tell them apart by letter case. */
export const sameGroup = (a: string, b: string) => a.toLowerCase() === b.toLowerCase()

/** The scope a form says, or what is wrong with it, by field (the limits of `PlacementScope` in partnerit-systems).
 *  Resource groups are read only for an Azure subscription; an error never repeats a group's name, the field marks it. */
export function readScope(t: T, kind: TargetKind, d: ScopeDraft, provider: Provider | null | undefined = null): { scope: Scope | null; errors: ScopeErrors } {
  if (d.whole) return { scope: { whole: true }, errors: {} }
  const errors: ScopeErrors = {}
  if (kind === 'cluster') {
    const namespaces = words(d.namespaces)
    const bad = namespaces.find((n) => !WORD.test(n))
    if (!namespaces.length) errors.namespaces = t('targets.scope.error.namespacesNeeded')
    else if (bad) errors.namespaces = t('targets.scope.error.name', { name: bad })
    else if (namespaces.length > 32) errors.namespaces = t('targets.scope.error.many', { n: 32 })
    return { scope: errors.namespaces ? null : { namespaces }, errors }
  }
  const azure = provider === 'azure'
  const groups = azure ? d.groups.map((g) => g.trim()).filter(Boolean) : []
  const regions = words(d.regions)
  const pairs = d.tags.split(/[\n,;]+/).map((x) => x.trim()).filter(Boolean)
  const badRegion = regions.find((r) => !WORD.test(r))
  const badTag = pairs.find((p) => !/^[^=]+=.+$/.test(p))
  if (groups.some((g) => !RESOURCE_GROUP_RULE.test(g))) errors.groups = t('targets.scope.error.group')
  else if (groups.some((g, i) => groups.findIndex((h) => sameGroup(g, h)) !== i)) errors.groups = t('targets.scope.error.groupTwice')
  else if (groups.length > MAX_RESOURCE_GROUPS) errors.groups = t('targets.scope.error.many', { n: MAX_RESOURCE_GROUPS })
  const nothing = !groups.length && !regions.length && !pairs.length
  if (nothing && azure) errors.groups = t('targets.scope.error.azureNeeded')
  else if (nothing) errors.regions = t(`targets.scope.error.${provider === 'gcp' ? 'gcp' : 'account'}Needed`)
  else if (badRegion) errors.regions = t('targets.scope.error.name', { name: badRegion })
  else if (regions.length > 8) errors.regions = t('targets.scope.error.many', { n: 8 })
  if (badTag) errors.tags = t('targets.scope.error.tag', { tag: badTag })
  else if (pairs.length > 8) errors.tags = t('targets.scope.error.many', { n: 8 })
  if (errors.groups || errors.regions || errors.tags) return { scope: null, errors }
  const tags = Object.fromEntries(pairs.map((p) => [p.slice(0, p.indexOf('=')).trim(), p.slice(p.indexOf('=') + 1).trim()]))
  return { scope: { ...(groups.length ? { resource_groups: groups } : {}), ...(regions.length ? { regions } : {}), ...(pairs.length ? { tags } : {}) }, errors }
}

/** The field a refusal of the core is about, when it says so (`data.field`: `resource_groups`, `regions`, `tags` or
 *  `namespaces`); its words then stand under that field, as the form's own errors do. */
export function refusedField(e: ApiError): keyof ScopeErrors | null {
  const field = e.data && typeof e.data === 'object' ? (e.data as Record<string, unknown>).field : null
  return field === 'resource_groups' ? 'groups' : field === 'regions' || field === 'tags' || field === 'namespaces' ? field : null
}

// ---- actions. Each throws the application's error; the answer replaces the row, and the lists are read again.

function put(row: TargetRow): void {
  const i = targets.view?.records.findIndex((r) => r.record_id === row.record_id) ?? -1
  if (i >= 0) targets.view!.records[i] = row
}
async function changed(row: TargetRow): Promise<TargetRow> {
  put(row)
  await reloadKb()
  return row
}

export const placeTarget = async (id: string, systemId: string, scope: Scope) => changed(await targetsApi.place(id, systemId, scope))
export const setTargetScope = async (id: string, systemId: string, scope: Scope) => changed(await targetsApi.setScope(id, systemId, scope))
export const unplaceTarget = async (id: string, systemId: string) => changed(await targetsApi.unplace(id, systemId))
export const setProduction = async (id: string, systemId: string | null, on: boolean) => changed(await targetsApi.setProduction(id, systemId, on))

/** The context or profile no longer reaches the record for this core; its file is not changed. */
export async function unlinkWay(row: TargetRow, way: { binding: string }): Promise<void> {
  await accessApi.retire(row.record_id, row.kind === 'cluster' ? 'k8s' : 'cloud', way.binding, null)
  await reloadKb()
}

export async function checkTarget(id: string, binding: string | null = null): Promise<CheckAnswer> {
  targets.contacting = { record: id, what: 'check' }
  try {
    const answer = await targetsApi.check(id, binding)
    put(answer.record)
    return answer
  } finally {
    targets.contacting = null
  }
}

export async function collectTarget(id: string): Promise<CollectionReport> {
  targets.contacting = { record: id, what: 'collect' }
  try {
    const answer = await targetsApi.collect(id)
    await changed(answer.record)
    return answer.report
  } finally {
    targets.contacting = null
  }
}

/** The lists are read after a link, so the new record can be shown at once. */
export async function afterLink(answer: LinkAnswer): Promise<LinkAnswer> {
  if (answer.state === 'linked') await reloadKb()
  return answer
}

export async function deleteTarget(id: string, confirmName: string): Promise<TargetDeleted> {
  const done = await targetsApi.delete(id, confirmName)
  delete kb.drafts[`host:${id}`]
  await reloadKb()
  return done
}

// ---- what a state means, in words

/** The command that contacts the record once and so starts its login: the person runs it, PartnerIT does not. The core
 *  gives it for an expired login; otherwise it is the provider's own command that reads who is signed in. */
export function loginCommand(way: Way, provider: Provider | null = null): string {
  if (way.login_command) return way.login_command
  if (way.context) return `${way.command} version`
  if (provider === 'azure') return way.meaning === 'needs_login' ? 'az login' : `az account show --subscription ${way.profile ?? ''}`.trim()
  if (provider === 'gcp') return way.meaning === 'needs_login' ? 'gcloud auth login' : `gcloud projects describe ${way.profile ?? ''}`.trim()
  return `${way.command} sts get-caller-identity`
}

/** What the person does about the state of a way; empty while it works, or before the first check. */
export function wayHint(t: T, way: Way, provider: Provider | null = null): string {
  const of = textOf({ kind: way.context ? 'cluster' : 'cloud_account', provider })
  switch (way.meaning) {
    case 'needs_login':
    case 'needs_person':
      return t(`targets.way.hint.${way.meaning}`)
    case 'not_reached':
      return t(`targets.way.hint.not_reached.${way.context ? 'cluster' : 'account'}`, { cloud: cloudName(t, provider) })
    case 'tool_missing':
      return t('targets.way.hint.tool_missing', { tool: way.context ? 'kubectl' : PROVIDER_TOOL[provider ?? 'aws'] })
    case 'do_not_use':
      return t(`targets.way.hint.${way.state === 'ambiguous' ? 'ambiguous' : 'moved'}.${of}`)
    case 'failed':
      return t('targets.way.hint.failed')
    default:
      return ''
  }
}
export const WAY_TONE: Record<WayMeaning, 'success' | 'warning' | 'danger' | 'neutral'> = {
  usable: 'success',
  needs_login: 'warning',
  needs_person: 'warning',
  not_reached: 'warning',
  tool_missing: 'warning',
  do_not_use: 'danger',
  failed: 'warning',
  not_checked: 'neutral',
}
export const WAY_ICON: Record<WayMeaning, 'check' | 'alert' | 'key' | 'ban' | 'clock'> = {
  usable: 'check',
  needs_login: 'key',
  needs_person: 'key',
  not_reached: 'alert',
  tool_missing: 'alert',
  do_not_use: 'ban',
  failed: 'alert',
  not_checked: 'clock',
}
/** The meaning of a state a check just answered with. */
export const meaningOf = (state: string): WayMeaning =>
  (({ ok: 'usable', login_expired: 'needs_login', needs_person: 'needs_person', unreachable: 'not_reached', tool_missing: 'tool_missing', moved: 'do_not_use', ambiguous: 'do_not_use' }) as Record<string, WayMeaning>)[state] ?? 'failed'
