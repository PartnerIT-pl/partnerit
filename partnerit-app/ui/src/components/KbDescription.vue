<script setup lang="ts">
// What is known about the shown item (KbView.vue), as data in groups (kb-facts.ts), not as the file agents read. From the top:
//   - whose the facts are and how fresh: one line that counts the collectors', the people's and the agents';
//   - the overview (KbOverview.vue) and the facts in conflict, each a button that goes to it, so a conflict is found without
//     opening a group;
//   - the groups by what an administrator looks for (system, network, storage, …): closed, a group says on its line what is in
//     it and whether agents or people recorded something there; open, KbFactBlock.vue shows it host by host. For a system the
//     group comes first and the hosts inside it: who asks for ports asks for those of all its hosts;
//   - at the end, closed, the collectors with their last run (KbSources.vue) and the file agents read (KbFile.vue).
// A description of a few facts is read whole: its groups are open, and there is no overview, filter or "Open all" to pass.
//
// What the person opened or closed stays so on the next item (`kb.folds`). The filter looks in the names, keys and values;
// while it has text, what is left is shown open, and Escape empties it before it closes the view.
//
// Motion only shows where something went: a group opens under its line (Fold.vue), the groups a filter leaves glide to their
// places, a value that changed while it was looked at is marked for a moment, also on the line of a closed group. None of it
// holds the page up, and with less motion asked for all of it stands still.
import { computed, nextTick, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { AgentFact, CollectedFact, HostFacts } from '../kb-api'
import { byPerson, changedFacts, factCount, FEW, filterOf, groupOf, groupsOf, incompleteRuns, lastRun, sourcesOf, wordsOf, type Group, type GroupId } from '../kb-facts'
import { factText, type ValuePart } from '../kb-fact-text'
import { kb, sameTarget } from '../kb'
import { kbErrorText, when } from '../kb-text'
import { moves } from '../motion'
import KbFactBlock from './KbFactBlock.vue'
import KbFile from './KbFile.vue'
import KbOverview from './KbOverview.vue'
import KbSources from './KbSources.vue'
import { elementId, factId, nameOf, provideFacts } from './kb-facts-context'
import EmptyState from './ui/EmptyState.vue'
import Fold from './ui/Fold.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'

const { t, te } = useI18n()
const text = factText(t, te)
const root = ref<HTMLElement | null>(null)
const body = ref<HTMLElement | null>(null)

const view = computed(() => kb.facts)
const isSystem = computed(() => view.value?.kind === 'system')
const hosts = computed(() => view.value?.hosts ?? [])
const total = computed(() => factCount(hosts.value))
const few = computed(() => total.value <= FEW)
const counts = computed(() => {
  const agent = hosts.value.flatMap((h) => h.agent)
  return { collected: hosts.value.reduce((n, h) => n + h.collected.length, 0), person: agent.filter(byPerson).length, agent: agent.filter((f) => !byPerson(f)).length }
})
const conflicts = computed(() => hosts.value.flatMap((h) => h.agent.filter((f) => f.conflict).map((f) => ({ h, f, name: text.label(f) ?? f.key }))))
const readAt = computed(() => lastRun(hosts.value))
const incomplete = computed(() => incompleteRuns(hosts.value))
const sources = computed(() => hosts.value.reduce((n, h) => n + sourcesOf(h).length, 0))

// ---- the filter

const typed = ref('')
const words = computed(() => (few.value ? [] : wordsOf(typed.value)))
const filtering = computed(() => words.value.length > 0)
const textOf = (h: HostFacts, f: CollectedFact | AgentFact) =>
  `${isSystem.value ? nameOf(h) : ''} ${t(`kb.fact.group.${groupOf(f.key, 'subject' in f ? f.subject : null)}`)} ${text.searchText(f)}`
const filter = computed(() => filterOf(hosts.value, textOf))
const groups = computed<Group[]>(() => (filtering.value ? groupsOf(hosts.value, filter.value(words.value)) : groupsOf(hosts.value)))
const found = computed(() => groups.value.reduce((n, g) => n + g.count, 0))
/** Closed by the person while the filter shows what it left open; forgotten with the text. */
const closedNow = reactive(new Set<GroupId>())

function onFilterKey(e: KeyboardEvent): void {
  if (e.key !== 'Escape' || !typed.value) return
  e.preventDefault()
  typed.value = ''
}

// ---- open and closed

const byItself = (id: GroupId) => few.value && (id !== 'ways' || groups.value.length === 1)
const isOpen = (id: GroupId) => (filtering.value ? !closedNow.has(id) : (kb.folds[id] ?? byItself(id)))
function toggle(id: GroupId): void {
  if (!filtering.value) kb.folds[id] = !isOpen(id)
  else if (!closedNow.delete(id)) closedNow.add(id)
}
const allOpen = computed(() => groups.value.every((g) => isOpen(g.id)))
function toggleAll(): void {
  const open = !allOpen.value
  for (const g of groups.value) if (isOpen(g.id) !== open) toggle(g.id)
}

/** While this is set, folds open and close at once: a filter changes several of them under the pointer, and a jump measures
 *  the page it scrolls. */
const still = ref(false)
let stillFrame = 0
function holdStill(): void {
  still.value = true
  cancelAnimationFrame(stillFrame)
  void nextTick(() => (stillFrame = requestAnimationFrame(() => (stillFrame = requestAnimationFrame(() => (still.value = false))))))
}
watch(
  words,
  () => {
    closedNow.clear()
    holdStill()
  },
  { flush: 'sync' },
)

/** What a closed group holds, on its line: its tables with how many rows, then the facts that stand alone with their values;
 *  of several hosts only what every one of them has and at most two values, so a value of one is not read as that of all. Else what was recorded. The line is
 *  cut where it ends, so the first ones are what is asked for most. */
function summary(g: Group): { name: string; value: ValuePart[] }[] {
  const tables = new Map<string, number>()
  for (const h of g.hosts) for (const f of h.families) tables.set(f.base, (tables.get(f.base) ?? 0) + f.rows.length)
  if (g.id === 'ways') return [...new Set(g.hosts.flatMap((h) => h.families.flatMap((f) => f.rows.map((r) => text.entryName(f.base, r.index, r)))))].slice(0, 6).map((name) => ({ name, value: [] }))
  const plain = (s: string): ValuePart[] => [{ text: s, marker: false }]
  const values = new Map<string, Map<string, ValuePart[]>>()
  for (const h of g.hosts) for (const c of h.scalars) if (text.scalarLabel(c.key)) values.set(c.key, (values.get(c.key) ?? new Map()).set(text.value(c.key, c.value), text.parts(c.key, c.value)))
  const alone = [...values].filter(([key, v]) => g.hosts.length === 1 || (v.size <= 2 && g.hosts.every((h) => h.scalars.some((c) => c.key === key)))).slice(0, 4)
  const recorded = tables.size || alone.length ? [] : g.hosts.flatMap((h) => h.recorded.flatMap((r) => r.facts)).slice(0, 4)
  return [
    ...[...tables].map(([base, n]) => ({ name: text.familyTitle(base), value: plain(String(n)) })),
    ...alone.map(([key, v]) => ({ name: text.scalarLabel(key)!, value: [...v.values()].flatMap((parts, i) => (i ? [...plain('; '), ...parts] : parts)) })),
    ...recorded.map((f) => ({ name: text.label(f) ?? f.key, value: text.parts(f.key, f.value) })),
  ]
}

// ---- going to a fact

const target = ref<string | null>(null)

/** Goes to a fact: its group is opened, the fact takes the keyboard in the middle of the page and stays marked until another
 *  one is gone to. A filter that hides it is emptied. */
async function reveal(h: HostFacts, id: string, group: GroupId): Promise<void> {
  holdStill()
  if (filtering.value && !document.getElementById(elementId(h, id))) typed.value = ''
  target.value = factId(h, id)
  if (!isOpen(group)) toggle(group)
  await nextTick()
  const el = document.getElementById(elementId(h, id))
  if (!el) return
  scrollToCentre(el)
  el.focus({ preventScroll: true })
}
const showRecorded = (h: HostFacts, f: AgentFact) => reveal(h, f.id, groupOf(f.key, f.subject))
function showCollected(h: HostFacts, f: AgentFact): void {
  if (f.collected_fact_id) void reveal(h, f.collected_fact_id, groupOf(f.key))
}

/** Brings an element to the middle of the pane that scrolls it, and only that pane: scrollIntoView would also move the
 *  window's own frame (its top bar), whose overflow is hidden but still scrollable by script. An element taller than the
 *  pane (a fact at a large text size) starts at the pane's top instead, so its beginning is read first. */
function scrollToCentre(el: HTMLElement): void {
  let pane = el.parentElement
  while (pane && !(/(auto|scroll)/.test(getComputedStyle(pane).overflowY) && pane.scrollHeight > pane.clientHeight)) pane = pane.parentElement
  if (!pane) return
  const box = el.getBoundingClientRect()
  const area = pane.getBoundingClientRect()
  const gap = box.height < area.height ? (area.height - box.height) / 2 : 8
  pane.scrollTop += box.top - area.top - gap
}

// ---- what just changed

const changed = ref<ReadonlySet<string>>(new Set())
let changedTimer = 0
/** How long a changed value stays marked; its colour fades within it (`fact-changed` in kb.css). */
const MARKED_MS = 2400
watch(view, (now, before) => {
  if (!now) typed.value = ''
  const sameItem = Boolean(now && before && sameTarget(now, before))
  if (!sameItem) {
    target.value = null
    changed.value = new Set()
    // Another item: its description comes in as one thing, once it is there.
    if (now) void nextTick(() => moves() && body.value?.animate([{ opacity: 0, translate: '0 0.375rem' }, { opacity: 1, translate: '0 0' }], { duration: 180, easing: 'cubic-bezier(0.2, 0.7, 0.3, 1)' }))
    return
  }
  const ids = changedFacts(before!.hosts, now!.hosts)
  if (!ids.size) return
  changed.value = ids
  window.clearTimeout(changedTimer)
  changedTimer = window.setTimeout(() => (changed.value = new Set()), MARKED_MS)
})
const hasChanged = (g: Group) => changed.value.size > 0 && g.hosts.some((h) => [...h.collected, ...h.recorded.flatMap((r) => r.facts)].some((f) => changed.value.has(factId(h.host, f.id))))
onBeforeUnmount(() => {
  window.clearTimeout(changedTimer)
  cancelAnimationFrame(stillFrame)
})

provideFacts(reactive({ text, system: isSystem, target, changed, showCollected, filtering }))
</script>

<template>
  <section ref="root" class="kb-part kb-description" :data-still="still || undefined" aria-labelledby="kb-facts-title" data-testid="kb-facts">
    <div class="kb-part-head">
      <h4 id="kb-facts-title" class="kb-section-title">{{ t('kb.fact.title') }}</h4>
      <span v-if="view && !few" class="facts-tools">
        <search class="facts-find">
          <label for="kb-facts-filter">{{ t('kb.fact.filter.label') }}</label>
          <input id="kb-facts-filter" v-model="typed" class="input" type="search" name="kb-facts-filter" autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="kb-facts-filter-count" :placeholder="t('kb.fact.filter.example')" data-testid="kb-facts-filter" @keydown="onFilterKey" />
        </search>
        <button v-if="groups.length" type="button" class="btn btn-sm" :aria-expanded="allOpen" data-testid="kb-facts-all" @click="toggleAll()">{{ t(allOpen ? 'kb.fact.closeAll' : 'kb.fact.openAll') }}</button>
      </span>
    </div>
    <p id="kb-facts-filter-count" class="visually-hidden" role="status" data-testid="kb-facts-filter-count">{{ filtering ? t('kb.fact.filter.count', { n: found }) : '' }}</p>

    <LoadingState v-if="kb.detailLoading && !view" :label="t('common.loading')" />
    <p v-else-if="kb.factsProblem" class="message" data-tone="danger" data-testid="kb-facts-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, kb.factsProblem) }}</span></p>
    <div v-show="view || kb.doc" ref="body" class="facts-body">
      <EmptyState v-if="view && isSystem && !hosts.length" icon="server" testid="kb-facts-none">{{ t('kb.facts.noHosts') }}</EmptyState>
      <EmptyState v-else-if="view && !total" icon="list" testid="kb-facts-none">
        {{ t('kb.facts.none') }}
        <template #hint>{{ t('kb.facts.noneHint') }}</template>
      </EmptyState>
      <template v-else-if="view">
        <p class="facts-summary" data-testid="kb-facts-summary" :data-conflicts="conflicts.length">
          <span v-if="readAt" data-testid="kb-facts-read">{{ t('kb.fact.readAt', { time: when(readAt) }) }}</span>
          <span>{{ t('kb.facts.countCollected', { n: counts.collected }) }}</span>
          <span v-if="counts.person" data-testid="kb-facts-count-person">{{ t('kb.facts.countPerson', { n: counts.person }) }}</span>
          <span v-if="counts.agent">{{ t('kb.facts.countAgent', { n: counts.agent }) }}</span>
          <span v-if="incomplete" class="fact-warning" data-testid="kb-facts-incomplete-count"><Icon name="alert" />{{ t('kb.fact.incompleteCount', { n: incomplete }) }}</span>
        </p>
        <div v-if="conflicts.length" class="facts-conflicts" data-testid="kb-facts-conflicts">
          <p class="fact-warning"><Icon name="alert" />{{ t('kb.facts.countConflicts', { n: conflicts.length }) }}</p>
          <ul>
            <li v-for="c in conflicts" :key="factId(c.h, c.f.id)"><button type="button" class="btn-link" data-testid="kb-facts-conflict" :data-target="c.f.id" @click="showRecorded(c.h, c.f)">{{ c.name }}</button><template v-if="isSystem">{{ ' ' }}<span class="muted">{{ nameOf(c.h) }}</span></template></li>
          </ul>
        </div>
        <KbOverview v-if="!few && !filtering" :hosts="hosts" />

        <TransitionGroup tag="div" name="facts-group" class="facts-groups" data-testid="kb-facts-groups">
          <Fold v-for="g in groups" :id="`kb-facts-${g.id}`" :key="g.id" :title="t(`kb.fact.group.${g.id}`)" :open="isOpen(g.id)" :testid="`kb-facts-group-${g.id}`" :data-changed="hasChanged(g) || undefined" @toggle="toggle(g.id)">
            <template #meta>
              <span v-if="!isOpen(g.id)" class="group-summary"><span v-for="(s, i) in summary(g)" :key="i">{{ s.name }}<template v-if="s.value.length">{{ ': ' }}<span class="group-summary-value"><span v-for="(p, j) in s.value" :key="j" :class="{ redacted: p.marker }">{{ p.text }}</span></span></template></span></span>
              <span class="group-marks">
                <span v-if="g.conflicts" class="fact-warning" data-testid="kb-group-conflicts"><Icon name="alert" /><span class="visually-hidden">{{ t('kb.facts.countConflicts', { n: g.conflicts }) }}</span><span aria-hidden="true">{{ g.conflicts }}</span></span>
                <span v-if="g.byPeople" class="muted" data-testid="kb-group-people"><Icon name="user" /><span class="visually-hidden">{{ t('kb.facts.countPerson', { n: g.byPeople }) }}</span><span aria-hidden="true">{{ g.byPeople }}</span></span>
                <span v-if="g.byAgents" class="muted" data-testid="kb-group-agents"><Icon name="agent" /><span class="visually-hidden">{{ t('kb.facts.countAgent', { n: g.byAgents }) }}</span><span aria-hidden="true">{{ g.byAgents }}</span></span>
              </span>
            </template>
            <KbFactBlock v-for="h in g.hosts" :key="h.host.host_id" :part="h" :group="g.id" />
          </Fold>
        </TransitionGroup>
        <div v-if="filtering && !groups.length" class="facts-none" data-testid="kb-facts-filter-none">
          <p>{{ t('kb.find.none', { text: typed.trim() }) }}</p>
          <button type="button" class="btn btn-sm" data-testid="kb-facts-filter-clear" @click="typed = ''">{{ t('kb.fact.filter.clear') }}</button>
        </div>
      </template>

      <!-- Where it all comes from, and what agents are told of it -->
      <div v-if="!filtering" class="facts-groups facts-origins">
        <Fold v-if="sources" id="kb-facts-sources" :title="t('kb.fact.source.title')" :open="kb.folds.sources ?? false" testid="kb-sources" @toggle="kb.folds.sources = !kb.folds.sources">
          <template #meta>
            <span class="group-summary"><span>{{ sources }}</span></span>
            <span v-if="incomplete" class="group-marks"><span class="fact-warning"><Icon name="alert" />{{ t('kb.fact.incompleteCount', { n: incomplete }) }}</span></span>
          </template>
          <KbSources :hosts="hosts" />
        </Fold>
        <Fold v-if="kb.doc || kb.docProblem" id="kb-facts-file" :title="t('kb.document.title')" :open="kb.folds.file ?? false" testid="kb-document" :data-exists="kb.doc?.exists" @toggle="kb.folds.file = !kb.folds.file">
          <p v-if="kb.docProblem" class="message" data-tone="danger" data-testid="kb-document-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, kb.docProblem) }}</span></p>
          <KbFile v-else />
        </Fold>
      </div>
    </div>
  </section>
</template>
