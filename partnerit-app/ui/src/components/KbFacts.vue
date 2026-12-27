<script setup lang="ts">
// The facts of the shown system or host as data (kb_facts), the third way to read a description beside the generated
// document and the notes. For a system, one section per host (by name, as the application orders them); for a host,
// its own facts with those agents recorded in each of its systems.
//
// Per host, up to three parts:
//   - what a person entered or confirmed (the ways into the host), only where there is any. Such a fact is listed like an
//     agent's; its author is the person's name, and a connection uses its value before every other (crates/kb/src/access.rs);
//   - what agents recorded (kb_fact), each with its source (the agent and conversation, the channel and session), its
//     date and its basis. Facts that disagree with a collector's value of the same key come first and carry a
//     "Conflict" mark, in a word and an icon, not in colour alone; under it the collected value, which counts, and
//     a way to that collected fact in the table (the keyboard goes to its row, which is marked until another is);
//   - what collectors read: a data table (ui-atoms/responsive-table: a labelled region that scrolls sideways, and
//     below 50 em of its width each row a card with its labels) of item, value, source (the collector and its exact
//     command) and the date the value was first read. A row an agent disagrees with carries a warning mark at its
//     start edge and says so in words.
// A detected secret arrives as its marker and is set apart; an item with any says how many, quietly.
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { AgentFact, CollectedFact, FactValue, HostFacts } from '../kb-api'
import { kb, systemRow } from '../kb'
import { authorText, collectorName, isClearedAccess, kbErrorText, shortId, when } from '../kb-text'
import EmptyState from './ui/EmptyState.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import StatusBadge from './ui/StatusBadge.vue'

const { t, te } = useI18n()

/** The collected row an agent fact's link moved to; marked until another one is. */
const target = ref<string | null>(null)
watch(
  () => kb.facts,
  () => (target.value = null),
)

const view = computed(() => kb.facts)
const isSystem = computed(() => view.value?.kind === 'system')
const total = computed(() => (view.value?.hosts ?? []).reduce((n, h) => n + h.collected.length + h.agent.length, 0))
const counts = computed(() => {
  const hosts = view.value?.hosts ?? []
  return {
    collected: hosts.reduce((n, h) => n + h.collected.length, 0),
    person: hosts.reduce((n, h) => n + h.agent.filter(byPerson).length, 0),
    agent: hosts.reduce((n, h) => n + h.agent.filter((f) => !byPerson(f)).length, 0),
    conflicts: hosts.reduce((n, h) => n + h.agent.filter((f) => f.conflict).length, 0),
  }
})

const hostName = (h: HostFacts) => h.machine_name ?? h.short_id ?? shortId(h.host_id)
/** A row's element id: fact ids are the knowledge base's own, the host keeps them apart in a system's view. */
const rowId = (h: HostFacts, factId: string) => `kb-fact-${h.host_id}-${factId}`

/** The author of a fact a person entered or confirmed (`PERSON_AUTHOR_PREFIX` in crates/kb/src/model.rs). */
const PERSON = /^user:/
const byPerson = (f: AgentFact) => PERSON.test(f.author)
/** The facts that were recorded, not collected: the people's, where there are any, and the agents'. Those in conflict come
 *  first, then the newest. */
const recordedParts = (h: HostFacts) => [
  ...(h.agent.some(byPerson) ? [{ who: 'person', facts: sorted(h.agent.filter(byPerson)) }] : []),
  { who: 'agent', facts: sorted(h.agent.filter((f) => !byPerson(f))) },
]
const sorted = (facts: AgentFact[]) =>
  [...facts].sort((a, b) => Number(b.conflict) - Number(a.conflict) || b.recorded_at.localeCompare(a.recorded_at))
const collectedOf = (h: HostFacts, f: AgentFact) => (f.collected_fact_id ? h.collected.find((c) => c.id === f.collected_fact_id) : undefined)
/** Whether an agent or a person recorded another value for this collected fact. */
const disputed = (h: HostFacts, c: CollectedFact) => h.agent.some((f) => f.conflict && f.collected_fact_id === c.id)

const MARKER = /(\[REDACTED:[^\]\s]*\])/g
/** A value as parts of text, with the markers of detected secrets apart; a list reads as its items separated by commas. */
function valueParts(v: FactValue): { text: string; marker: boolean }[] {
  const text = typeof v === 'boolean' ? t(v ? 'kb.facts.yes' : 'kb.facts.no') : Array.isArray(v) ? v.join(', ') : String(v)
  return text
    .split(MARKER)
    .filter(Boolean)
    .map((p) => ({ text: p, marker: p.startsWith('[REDACTED:') }))
}

const SUBJECTS = ['os', 'version', 'service', 'port', 'role', 'dependency', 'network', 'storage', 'hardware', 'software', 'config', 'other']
/** What a fact of an agent is about, by its catalogue name; a subject this page does not know yet is shown as it is. */
const subjectName = (subject: string) => (SUBJECTS.includes(subject) ? t(`kb.facts.subject.${subject}`) : subject)

const CHANNELS = ['ssh', 'rdp', 'vnc', 'web', 'telnet', 'serial', 'local', 'other']
/** Which value counts where a collector read another one. The document shows the collected value; a connection uses what the
 *  person entered here. Whose word a person's fact from another core is, the page does not know, so nothing is said of it. */
const conflictHint = (f: AgentFact) => t(`kb.facts.${!byPerson(f) ? 'conflictHint' : f.origin ? 'conflictHintElsewhere' : 'conflictHintPerson'}`)

/** How a fact was learned: the channel, and the session where there was one. A person's entry has none. */
function channel(f: AgentFact): string {
  if (byPerson(f) && f.protocol === 'other' && !f.session) return ''
  const via = CHANNELS.includes(f.protocol) ? t(`kb.facts.channel.${f.protocol}`) : f.protocol
  return f.session ? t('kb.facts.inSession', { channel: via, session: f.session }) : via
}

const collector = (id: string) => collectorName(t, te, { id, platform: '', purpose: '', privileged: false })

function imported(o: NonNullable<AgentFact['origin']>): string {
  const at = when(o.imported_at)
  return o.device ? t('kb.facts.importedFrom', { device: shortId(o.device), time: at }) : t('kb.facts.imported', { time: at })
}

/** Moves to the collected fact an agent's fact disagrees with (or agrees with): its row takes the keyboard. */
async function showCollected(h: HostFacts, f: AgentFact): Promise<void> {
  if (!f.collected_fact_id) return
  target.value = rowId(h, f.collected_fact_id)
  await nextTick()
  const row = document.getElementById(target.value)
  if (!row) return
  scrollToCentre(row)
  row.focus({ preventScroll: true })
}

/** Brings an element to the middle of the pane that scrolls it, and only that pane: scrollIntoView would also move
 *  the window's own frame (its top bar), whose overflow is hidden but still scrollable by script. An element taller
 *  than the pane (a card at a large text size) starts at the pane's top instead, so its beginning is read first. */
function scrollToCentre(el: HTMLElement): void {
  let pane = el.parentElement
  while (pane && !(/(auto|scroll)/.test(getComputedStyle(pane).overflowY) && pane.scrollHeight > pane.clientHeight)) pane = pane.parentElement
  if (!pane) return
  const box = el.getBoundingClientRect()
  const view = pane.getBoundingClientRect()
  const gap = box.height < view.height ? (view.height - box.height) / 2 : 8
  pane.scrollTop += box.top - view.top - gap
}

/** A key with places to break after its dots and underscores, so a narrow column never splits a word of it. */
const keyParts = (key: string) => key.match(/[^._]*[._]?/g)!.filter(Boolean)
</script>

<template>
  <LoadingState v-if="kb.detailLoading && !kb.facts" :label="t('common.loading')" />
  <p v-else-if="kb.factsProblem" class="message" data-tone="danger" data-testid="kb-facts-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, kb.factsProblem) }}</span></p>
  <EmptyState v-else-if="view && isSystem && !view.hosts.length" icon="server" testid="kb-facts-none">
    {{ t('kb.facts.noHosts') }}
  </EmptyState>
  <EmptyState v-else-if="view && !total" icon="list" testid="kb-facts-none">
    {{ t('kb.facts.none') }}
    <template #hint>{{ t('kb.facts.noneHint') }}</template>
  </EmptyState>
  <template v-else-if="view">
    <p class="kb-facts-summary" data-testid="kb-facts-summary" :data-conflicts="counts.conflicts">
      <span>{{ t('kb.facts.countCollected', { n: counts.collected }) }}</span>
      <span v-if="counts.person" data-testid="kb-facts-count-person">{{ t('kb.facts.countPerson', { n: counts.person }) }}</span>
      <span>{{ t('kb.facts.countAgent', { n: counts.agent }) }}</span>
      <span v-if="counts.conflicts" class="kb-facts-conflicts"><Icon name="alert" />{{ t('kb.facts.countConflicts', { n: counts.conflicts }) }}</span>
    </p>
    <section
      v-for="h in view.hosts"
      :key="h.host_id"
      class="kb-facts-host"
      data-testid="kb-facts-host"
      :data-id="h.host_id"
      :aria-labelledby="isSystem ? `kb-facts-host-${h.host_id}` : undefined"
    >
      <h4 v-if="isSystem" :id="`kb-facts-host-${h.host_id}`" class="kb-facts-host-title"><Icon name="server" />{{ hostName(h) }}</h4>

      <!-- What people and agents recorded -->
      <section v-for="part in recordedParts(h)" :key="part.who" class="kb-facts-part" :aria-labelledby="`kb-facts-${part.who}-${h.host_id}`" :data-testid="`kb-facts-${part.who}`">
        <h5 :id="`kb-facts-${part.who}-${h.host_id}`" class="kb-facts-part-title">{{ t(`kb.facts.${part.who}Title`) }} <span class="muted">{{ part.facts.length }}</span></h5>
        <p v-if="!part.facts.length" class="field-hint" data-testid="kb-facts-agent-none">{{ t('kb.facts.agentNone') }}</p>
        <ol v-else class="kb-agent-facts">
          <li
            v-for="f in part.facts"
            :key="f.id"
            class="kb-agent-fact"
            :data-testid="`kb-${part.who}-fact`"
            :data-id="f.id"
            :data-conflict="f.conflict || undefined"
          >
            <p class="kb-agent-fact-head">
              <span v-if="f.subject" class="kb-fact-subject" data-testid="kb-agent-fact-subject" :data-subject="f.subject">{{ subjectName(f.subject) }}</span>
              <code class="kb-fact-key"><template v-for="(p, i) in keyParts(f.key)" :key="i">{{ p }}<wbr /></template></code>
              <StatusBadge v-if="f.conflict" tone="warning" icon="alert" data-testid="kb-agent-fact-conflict">{{ t('kb.facts.conflict') }}</StatusBadge>
            </p>
            <p class="kb-fact-value" data-testid="kb-agent-fact-value">
              <span v-if="isClearedAccess(f.key, f.value)" class="muted" data-testid="kb-agent-fact-cleared">{{ t('kb.facts.cleared') }}</span>
              <template v-for="(p, i) in valueParts(f.value)" v-else :key="i"><span v-if="p.marker" class="redacted">{{ p.text }}</span><template v-else>{{ p.text }}</template></template>
            </p>
            <div v-if="f.conflict" class="kb-fact-dispute" data-testid="kb-agent-fact-dispute">
              <p>
                <span class="muted">{{ t('kb.facts.collectedValue') }}</span>
                <template v-if="collectedOf(h, f)">
                  {{ ' ' }}<template v-for="(p, i) in valueParts(collectedOf(h, f)!.value)" :key="i"><span v-if="p.marker" class="redacted">{{ p.text }}</span><template v-else>{{ p.text }}</template></template>
                </template>
              </p>
              <p class="field-hint">{{ conflictHint(f) }}</p>
              <button
                v-if="collectedOf(h, f)"
                type="button"
                class="btn-link"
                data-testid="kb-agent-fact-collected"
                :data-target="f.collected_fact_id"
                :aria-controls="rowId(h, f.collected_fact_id!)"
                @click="showCollected(h, f)"
              >{{ t('kb.facts.showCollected') }}</button>
            </div>
            <p v-else-if="collectedOf(h, f) && !isClearedAccess(f.key, f.value)" class="kb-fact-agrees muted" data-testid="kb-agent-fact-agrees"><Icon name="check" />{{ t('kb.facts.agrees') }}</p>
            <p class="kb-fact-meta">
              <span data-testid="kb-agent-fact-author">{{ authorText(t, te, f.author.replace(PERSON, '')) }}</span>
              <span class="muted">{{ when(f.recorded_at) }}</span>
              <span v-if="channel(f)" class="muted" data-testid="kb-agent-fact-channel">{{ channel(f) }}</span>
              <span v-if="f.system_id && !isSystem" class="muted">{{ t('kb.notes.inSystem', { system: systemRow(f.system_id)?.name ?? shortId(f.system_id) }) }}</span>
            </p>
            <p v-if="f.basis" class="kb-fact-basis"><span class="muted">{{ t('kb.facts.basis') }}</span> {{ f.basis }}</p>
            <p v-if="f.origin" class="kb-fact-note muted" data-testid="kb-agent-fact-origin"><Icon name="cloud" />{{ imported(f.origin) }}</p>
            <p v-if="f.redacted" class="kb-fact-note muted" data-testid="kb-fact-redacted"><Icon name="key" />{{ t('kb.notes.redacted', { n: f.redacted }) }}</p>
          </li>
        </ol>
      </section>

      <!-- What collectors read -->
      <section class="kb-facts-part" :aria-labelledby="`kb-facts-collected-${h.host_id}`">
        <h5 :id="`kb-facts-collected-${h.host_id}`" class="kb-facts-part-title">{{ t('kb.facts.collectedTitle') }} <span class="muted">{{ h.collected.length }}</span></h5>
        <p v-if="!h.collected.length" class="field-hint" data-testid="kb-facts-collected-none">{{ t('kb.facts.collectedNone') }}</p>
        <div
          v-else
          class="kb-facts-region"
          role="region"
          tabindex="0"
          :aria-label="t('kb.facts.tableLabel', { host: hostName(h) })"
          data-testid="kb-facts-collected"
        >
          <table class="data-table kb-facts-table">
            <thead>
              <tr>
                <th scope="col">{{ t('kb.facts.col.item') }}</th>
                <th scope="col">{{ t('kb.facts.col.value') }}</th>
                <th scope="col">{{ t('kb.facts.col.source') }}</th>
                <th scope="col">{{ t('kb.facts.col.read') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="c in h.collected"
                :id="rowId(h, c.id)"
                :key="c.id"
                tabindex="-1"
                data-testid="kb-collected-fact"
                :data-id="c.id"
                :data-flag="disputed(h, c) ? 'warning' : undefined"
                :data-target="target === rowId(h, c.id) || undefined"
              >
                <td :data-label="t('kb.facts.col.item')"><code class="kb-fact-key"><template v-for="(p, i) in keyParts(c.key)" :key="i">{{ p }}<wbr /></template></code></td>
                <td :data-label="t('kb.facts.col.value')" class="kb-fact-cell-value">
                  <template v-for="(p, i) in valueParts(c.value)" :key="i"><span v-if="p.marker" class="redacted">{{ p.text }}</span><template v-else>{{ p.text }}</template></template>
                  <span v-if="c.confidence === 'to_confirm'" class="kb-fact-sub muted" data-testid="kb-collected-to-confirm">{{ t('kb.facts.toConfirm') }}</span>
                  <span v-if="disputed(h, c)" class="kb-fact-sub kb-fact-disputed" data-testid="kb-collected-disputed"><Icon name="alert" />{{ t('kb.facts.disputed') }}</span>
                  <span v-if="c.redacted" class="kb-fact-sub muted"><Icon name="key" />{{ t('kb.notes.redacted', { n: c.redacted }) }}</span>
                  <span v-if="c.origin" class="kb-fact-sub muted"><Icon name="cloud" />{{ imported(c.origin) }}</span>
                </td>
                <td :data-label="t('kb.facts.col.source')">
                  <span>{{ collector(c.collector) }}</span>
                  <code class="kb-fact-command">{{ c.command }}</code>
                </td>
                <td :data-label="t('kb.facts.col.read')" class="cell-fixed">{{ when(c.collected_at) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </section>
  </template>
</template>
