<script setup lang="ts">
// The "Issues" view: the issues of every database of the core in use in one place (issues.ts; the contract is
// crates/services/src/issues.rs). Like the Systems view it covers the terminals; Escape or Close goes back.
//
//   - the head: "New issue" and Close;
//   - five looks at the same issues: Overview (the numbers and what can be started), Tree (parents and what waits for
//     what), Ready, Open, All; and the filters, which stay while the look changes;
//   - the list, at full width; an issue that is shown stands beside it (IssueDetail.vue). A compact window shows one of
//     the two, with a way back. Escape closes the issue first, then the view.
//
// The list is one tab stop (arrows, Home, End). In the tree the arrows Right and Left unfold and fold, as a tree does.
// What could not be read is named, and a list that is only a part says so: a missing issue never looks like none.
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { coreTag } from '../cores'
import { blockedOnes, clearIssueFilters, closeIssue, closeIssues, failedShown, filtersOn, ISSUE_VIEWS, issueKey, issues, issueTree, listed, newIssue, NO_FILTER, outside, reloadIssues, sameIssue, selectIssue, targetKey, type IssueRefOf, type IssuesView } from '../issues'
import { ISSUE_TYPES } from '../issues-api'
import { issueErrorText, placeWord, priorityWord, typeWord } from '../issue-text'
import { everyHost, kb } from '../kb'
import { withKeys } from '../keyboard'
import { showView } from '../panels'
import { hostName } from '../registry'
import { useRoving } from '../roving'
import { app } from '../state'
import { focusActiveTerminal } from '../workspace'
import { hostInScope, systemInScope } from '../workspace-scope'
import WorkspaceFilter from './WorkspaceFilter.vue'
import WorkspaceFilterNote from './WorkspaceFilterNote.vue'
import IssueDetail from './IssueDetail.vue'
import IssueLine from './IssueLine.vue'
import IssueOverview from './IssueOverview.vue'
import EmptyState from './ui/EmptyState.vue'
import { systemWords } from '../system-place'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'

const { t, te } = useI18n()
const heading = ref<HTMLElement | null>(null)
const list = ref<HTMLElement | null>(null)
const detail = ref<InstanceType<typeof IssueDetail> | null>(null)
let opener: HTMLElement | null = null

// ---- opening, closing, the keyboard

function close(): void {
  const back = opener
  showView(null)
  requestAnimationFrame(() => {
    if (back?.isConnected && back.offsetParent !== null) back.focus()
    else focusActiveTerminal()
  })
}
function onKey(e: KeyboardEvent): void {
  if (e.key !== 'Escape' || e.defaultPrevented) return
  if ((e.target as HTMLElement).closest('dialog, [popover]')) return
  e.preventDefault()
  if (issues.selected) closeDetail()
  else close()
}
watch(
  () => issues.open,
  (open) => {
    if (!open) return
    opener = document.activeElement instanceof HTMLElement && document.activeElement !== document.body ? document.activeElement : null
    void nextTick(() => requestAnimationFrame(() => (issues.selected && detail.value ? detail.value.focus() : heading.value?.focus())))
  },
  { immediate: true },
)
onBeforeUnmount(() => closeIssues())

/** The issue that was shown has the keyboard again, in the list. */
function closeDetail(): void {
  const of = issues.selected
  closeIssue()
  void nextTick(() => {
    const row = of && list.value?.querySelector<HTMLElement>(`[data-issue-key="${CSS.escape(issueKey(of))}"]`)
    if (row) row.focus()
    else if (!focusList()) heading.value?.focus()
  })
}
function focusList(): boolean {
  const el = items()[0]
  el?.focus()
  return Boolean(el)
}

/** Shows an issue. Beside the list the keyboard stays in the list; where the issue takes its place, it goes along. */
function show(issue: IssueRefOf): void {
  selectIssue(issue)
  void nextTick(() => {
    if (!list.value?.getClientRects().length) detail.value?.focus()
  })
}
/** From the page of an issue to another one: what was pressed is gone, so the keyboard goes to the new heading. */
function showNext(issue: IssueRefOf): void {
  selectIssue(issue)
  void nextTick(() => detail.value?.focus())
}

// ---- the looks and the filters

function look(view: IssuesView): void {
  // "Ready" is a state itself, and only "All" has closed issues: a state left from another look would empty the list.
  if (view === 'ready' || (view !== 'all' && issues.filter.state === 'closed')) issues.filter.state = ''
  issues.view = view
}
/** A number or a system of the overview was pressed: the list it counts. */
function follow(view: IssuesView, filter: Partial<typeof NO_FILTER>): void {
  Object.assign(issues.filter, filter)
  issues.view = view
  void nextTick(() => focusList() || heading.value?.focus())
}
function clearFilters(): void {
  clearIssueFilters()
  void nextTick(() => document.getElementById('issues-text')?.focus())
}

/** The databases that can be chosen: the systems the workspace filter shows, the groups of systems, and the one for no system. */
const targets = computed(() => {
  const out: { key: string; label: string }[] = kb.systems.filter(systemInScope('issues')).map((s) => ({ key: `system:${s.id}`, label: systemWords(t, s) }))
  for (const d of issues.databases) if (d.db.target.kind !== 'system') out.push({ key: targetKey(d.db.target), label: placeWord(t, d.db) })
  return out
})
const hosts = computed(() => {
  const of = issues.filter.target.startsWith('system:') ? (kb.systems.find((s) => `system:${s.id}` === issues.filter.target)?.hosts ?? []) : everyHost().filter(hostInScope('issues'))
  return of.map((h) => ({ id: h.host_id, label: hostName(h) })).sort((a, b) => a.label.localeCompare(b.label))
})
// A host that the chosen system does not have would leave an empty list without a reason in sight.
watch(
  () => issues.filter.target,
  (target) => {
    if (target && issues.filter.host && issues.filter.host !== 'none' && kb.systems.length && !hosts.value.some((h) => h.id === issues.filter.host)) issues.filter.host = ''
  },
)
const STATES = ['ready', 'in_progress', 'blocked', 'deferred'] as const
const types = computed(() => [...new Set<string>([...ISSUE_TYPES, ...issues.list.map((r) => r.issue_type)])])

// A narrow window shows the search and the place; the rest is behind a button, which counts what is set there. A window
// with room shows them all and has no button (issues.css).
const more = ref(false)
const foldedFilters = computed(() => [issues.filter.state, issues.filter.type, issues.filter.priority].filter(Boolean).length)

// ---- the list

const folded = ref(new Set<string>())
const nodes = computed(() => (issues.view === 'tree' ? issueTree(listed.value, folded.value) : []))
const current = (r: IssueRefOf) => sameIssue(issues.selected, r)

const { items } = useRoving(list, {
  items: '[data-issue-item]',
  orientation: 'vertical',
  current: () => list.value?.querySelector<HTMLElement>('[data-current=true]') ?? null,
})
function fold(key: string, on: boolean): void {
  const next = new Set(folded.value)
  if (on) next.add(key)
  else next.delete(key)
  folded.value = next
}
function onTreeKey(e: KeyboardEvent): void {
  if (e.ctrlKey || e.altKey || e.metaKey) return
  const el = (e.target as HTMLElement).closest<HTMLElement>('[role=treeitem]')
  const i = nodes.value.findIndex((n) => n.key === el?.dataset.issueKey)
  const node = nodes.value[i]
  if (!node) return
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault()
    show(node.row)
  } else if (e.key === 'ArrowRight') {
    e.preventDefault()
    if (node.children && folded.value.has(node.key)) fold(node.key, false)
    else if (node.children) items()[i + 1]?.focus()
  } else if (e.key === 'ArrowLeft') {
    e.preventDefault()
    if (node.children && !folded.value.has(node.key)) return fold(node.key, true)
    for (let k = i - 1; k >= 0; k--) if (nodes.value[k]!.depth < node.depth) return items()[k]?.focus()
  }
}

const readAgain = () => void reloadIssues()
const oneTarget = computed(() => issues.filter.target !== '')
const status = computed(() => (issues.view === 'overview' ? '' : t('issues.count', { n: listed.value.length })))
/** Why nothing is listed: the filters, everything waits for something, or there is nothing. */
const none = computed(() => (filtersOn.value ? 'filtered' : issues.view === 'ready' && blockedOnes.value.length ? 'waiting' : issues.view === 'ready' ? 'ready' : issues.view === 'all' ? 'all' : 'open'))
/** No issue anywhere: the view says what issues are for, instead of a row of zeros. */
const nothing = computed(() => !filtersOn.value && !issues.failed.length && issues.databases.every((d) => d.counts.total === 0))
</script>

<template>
  <section
    v-show="issues.open"
    id="issues-view"
    class="main-view issues-view"
    data-testid="issues-view"
    aria-labelledby="issues-title"
    :data-pane="issues.selected ? 'detail' : 'list'"
    :data-loaded="issues.loaded"
    :data-look="issues.view"
    @keydown="onKey"
  >
    <header class="view-head">
      <h2 id="issues-title" ref="heading" tabindex="-1"><Icon name="issues" />{{ t('issues.title') }}</h2>
      <span class="muted issues-reading" role="status" data-testid="issues-reading">{{ issues.loading && issues.loaded ? t('issues.reading') : '' }}</span>
      <div class="actions">
        <button v-if="issues.loaded && !nothing" type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="issue-new" @click="newIssue()"><Icon name="plus" />{{ t('issues.new') }}</button>
        <button v-tip="withKeys(t('issues.close'), 'issues')" type="button" class="btn btn-sm btn-quiet" data-testid="issues-close" @click="close()"><Icon name="x" />{{ t('issues.close') }}</button>
      </div>
    </header>
    <p v-if="coreTag(t, app.state?.active_core)" class="panel-core" data-testid="issues-core" :data-core="app.state?.active_core">
      <Icon name="server" /><span>{{ t('cores.tag.line', { core: coreTag(t, app.state?.active_core) }) }}</span>
    </p>
    <div v-if="issues.problem" class="message" data-tone="danger">
      <Icon name="alert" /><span role="alert" data-testid="issues-problem">{{ issueErrorText(t, te, issues.problem) }}</span>
      <button type="button" class="btn btn-sm" data-testid="issues-retry" :aria-disabled="issues.loading" @click="readAgain()"><Icon name="refresh" />{{ issues.loading ? t('cores.failed.retrying') : t('cores.failed.retry') }}</button>
    </div>
    <div v-if="failedShown.length" class="message" data-tone="warning" data-testid="issues-failed" :data-count="failedShown.length">
      <Icon name="alert" />
      <div class="stack">
        <p>{{ t('issues.failed', { n: failedShown.length }) }}</p>
        <ul class="issues-failed-list">
          <li v-for="f in failedShown" :key="targetKey(f.db.target)"><strong>{{ placeWord(t, f.db) }}</strong>: {{ issueErrorText(t, te, f.error) }}</li>
        </ul>
      </div>
      <button type="button" class="btn btn-sm" :aria-disabled="issues.loading" data-testid="issues-failed-retry" @click="readAgain()"><Icon name="refresh" />{{ t('issues.readAgain') }}</button>
    </div>

    <template v-if="!issues.loaded">
      <LoadingState v-if="!issues.problem" class="kb-loading" :label="t('issues.loading')" :text="t('issues.loading')" />
    </template>
    <EmptyState v-else-if="nothing" icon="issues" testid="issues-none">
      {{ t('issues.none.title') }}
      <template #hint>{{ t('issues.none.hint') }}</template>
      <template #action><button type="button" class="btn btn-primary" aria-haspopup="dialog" data-testid="issue-new" @click="newIssue()"><Icon name="plus" />{{ t('issues.new') }}</button></template>
    </EmptyState>
    <template v-else>
      <div class="issues-bar">
        <div class="segmented" role="group" :aria-label="t('issues.look.label')">
          <span class="segmented-buttons">
            <button v-for="v in ISSUE_VIEWS" :key="v" type="button" class="btn btn-sm" :aria-pressed="issues.view === v" :data-testid="`issues-look-${v}`" @click="look(v)">{{ t(`issues.look.${v}`) }}</button>
          </span>
        </div>
        <span class="muted" role="status" data-testid="issues-count" :data-count="listed.length">{{ status }}</span>
      </div>
      <search class="filters issues-filters" :data-more="more">
        <div class="field field-wide">
          <label for="issues-text">{{ t('issues.filter.text') }}</label>
          <input id="issues-text" v-model="issues.filter.text" class="input" type="search" name="issues-text" autocomplete="off" spellcheck="false" data-testid="issues-filter-text" @keydown.escape="issues.filter.text && ($event.preventDefault(), (issues.filter.text = ''))" />
        </div>
        <WorkspaceFilter view="issues" :outside="outside ? t('issues.outside', { n: outside }) : undefined" apart />
        <div class="field issues-filter-place">
          <label for="issues-target">{{ t('issues.filter.target') }}</label>
          <span class="select-wrap">
            <select id="issues-target" v-model="issues.filter.target" class="input" name="issues-target" data-testid="issues-filter-target">
              <option value="">{{ t('issues.filter.any') }}</option>
              <option v-for="o in targets" :key="o.key" :value="o.key">{{ o.label }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </div>
        <div class="field issues-filter-place">
          <label for="issues-host">{{ t('issues.filter.host') }}</label>
          <span class="select-wrap">
            <select id="issues-host" v-model="issues.filter.host" class="input" name="issues-host" data-testid="issues-filter-host">
              <option value="">{{ t('issues.filter.any') }}</option>
              <option value="none">{{ t('issues.filter.noHost') }}</option>
              <option v-for="h in hosts" :key="h.id" :value="h.id">{{ h.label }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </div>
        <div v-if="issues.view !== 'ready'" class="field issues-filter-more">
          <label for="issues-state">{{ t('issues.filter.state') }}</label>
          <span class="select-wrap">
            <select id="issues-state" v-model="issues.filter.state" class="input" name="issues-state" data-testid="issues-filter-state">
              <option value="">{{ t('issues.filter.any') }}</option>
              <option v-for="s in STATES" :key="s" :value="s">{{ t(`issues.state.${s}`) }}</option>
              <option v-if="issues.view === 'all'" value="closed">{{ t('issues.state.closed') }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </div>
        <div class="field issues-filter-more">
          <label for="issues-type">{{ t('issues.filter.type') }}</label>
          <span class="select-wrap">
            <select id="issues-type" v-model="issues.filter.type" class="input" name="issues-type" data-testid="issues-filter-type">
              <option value="">{{ t('issues.filter.any') }}</option>
              <option v-for="x in types" :key="x" :value="x">{{ typeWord(t, te, x) }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </div>
        <div class="field issues-filter-more">
          <label for="issues-priority">{{ t('issues.filter.priority') }}</label>
          <span class="select-wrap">
            <select id="issues-priority" v-model="issues.filter.priority" class="input" name="issues-priority" data-testid="issues-filter-priority">
              <option value="">{{ t('issues.filter.any') }}</option>
              <option v-for="p in 5" :key="p" :value="String(p - 1)">{{ priorityWord(t, te, p - 1) }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </div>
        <button v-if="filtersOn" type="button" class="btn btn-sm" data-testid="issues-filter-clear" @click="clearFilters()">{{ t('issues.filter.clear') }}</button>
        <button type="button" class="btn issues-more" :aria-expanded="more" data-testid="issues-filters-toggle" @click="more = !more"><Icon name="filter" />{{ t('issues.filter.more') }}<span v-if="foldedFilters" class="count" data-testid="issues-filters-folded">{{ foldedFilters }}</span><Icon :name="more ? 'chevronDown' : 'chevronRight'" /></button>
      </search>
      <WorkspaceFilterNote view="issues" :outside="outside ? t('issues.outside', { n: outside }) : undefined" />
      <p v-if="issues.cut" class="message" data-tone="info" data-testid="issues-cut"><Icon name="info" /><span>{{ t('issues.cut', { n: issues.list.length, total: issues.total }) }}</span></p>

      <div class="issues-layout" :data-split="issues.selected ? true : undefined">
        <div ref="list" class="issues-pane" data-testid="issues-list">
          <IssueOverview v-if="issues.view === 'overview'" @show="show" @follow="follow" />
          <div v-else-if="!listed.length" class="issues-nothing" data-testid="issues-list-none" :data-why="none">
            <p>{{ t(`issues.nothing.${none}`) }}</p>
            <button v-if="none === 'filtered'" type="button" class="btn btn-sm" @click="clearFilters()">{{ t('issues.filter.clear') }}</button>
          </div>
          <div v-else-if="issues.view === 'tree'" class="issue-rows" role="tree" :aria-label="t('issues.look.tree')" data-testid="issues-tree" @keydown="onTreeKey">
            <div
              v-for="n in nodes"
              :key="n.key"
              class="issue-row"
              role="treeitem"
              data-issue-item
              data-testid="issue-row"
              :data-id="n.row.id"
              :data-issue-key="n.key"
              :data-current="current(n.row) || undefined"
              :data-waits="n.waits || undefined"
              :aria-level="n.depth + 1"
              :aria-expanded="n.children ? !folded.has(n.key) : undefined"
              :aria-selected="current(n.row)"
              :style="{ '--depth': n.depth }"
              @click="show(n.row)"
            >
              <span class="issue-fold" aria-hidden="true" @click="n.children && ($event.stopPropagation(), fold(n.key, !folded.has(n.key)))"><Icon v-if="n.children" :name="folded.has(n.key) ? 'chevronRight' : 'chevronDown'" /></span>
              <IssueLine :issue="n.row" :no-system="oneTarget" />
            </div>
          </div>
          <ul v-else class="issue-rows">
            <li v-for="r in listed" :key="issueKey(r)">
              <button type="button" class="issue-row" data-issue-item data-testid="issue-row" :data-id="r.id" :data-issue-key="issueKey(r)" :data-current="current(r) || undefined" :aria-current="current(r) ? 'true' : undefined" @click="show(r)"><IssueLine :issue="r" :no-system="oneTarget" /></button>
            </li>
          </ul>
        </div>
        <IssueDetail v-if="issues.selected" ref="detail" :key="issueKey(issues.selected)" @back="closeDetail()" @show="showNext" />
      </div>
    </template>
  </section>
</template>
