<script setup lang="ts">
// One group of facts of one host (KbDescription.vue): first what the collectors read, as names with values and as tables,
// then what people and agents recorded, block by block. Over each block stands once whose it is and what all of it shares
// (who, the way, the session, the day); the collectors' own is first because it counts where the two differ.
//
// Where a value comes from in detail (its key, the collector, when it was first read; how an agent learned it) is behind one
// button of the block: it is asked about one value in a while, not read every time.
//
// A recorded fact in conflict carries a mark in a word and an icon, the collected value, what counts, and a way to that
// collected fact; the collected fact says that another value was recorded.
import { computed, ref, useId } from 'vue'
import { useI18n } from 'vue-i18n'
import type { AgentFact, CollectedFact } from '../kb-api'
import type { FamilyRow, Family, GroupHost, GroupId, Recording } from '../kb-facts'
import { systemRow } from '../kb'
import { authorText, basisText, isClearedAccess, shortId, when } from '../kb-text'
import { keyParts } from '../kb-fact-text'
import { dateOnly } from '../datetime'
import KbFactValue from './KbFactValue.vue'
import KbKey from './KbKey.vue'
import KbPercent from './KbPercent.vue'
import Icon from './ui/Icon.vue'
import StatusBadge from './ui/StatusBadge.vue'
import { elementId, factId, nameOf, useFacts } from './kb-facts-context'

const props = defineProps<{ part: GroupHost; group: GroupId }>()
const { t, te } = useI18n()
const facts = useFacts()
const h = computed(() => props.part.host)
const uid = useId()

/** The ways in: each entry is a list of its fields under its name, not a row. */
const entries = computed(() => props.group === 'ways')
/** Keys and sources are shown. */
const detail = ref(false)

// ---- what the collectors read

const names = computed(() => [...new Set(props.part.collected.map((f) => f.collector))])
/** The newest run of the collectors of this block, when the core says it. */
const readAt = computed(() => runs.value.reduce<string | null>((n, r) => (!n || r.collected_at > n ? r.collected_at : n), null))
const runs = computed(() => (h.value.runs ?? []).filter((r) => names.value.includes(r.collector)))
const incomplete = computed(() => runs.value.some((r) => !r.complete))
const unsure = computed(() => props.part.collected.some((f) => f.confidence === 'to_confirm'))
const hidden = computed(() => [...props.part.collected, ...props.part.recorded.flatMap((r) => r.facts)].reduce((n, f) => n + f.redacted, 0))

interface List {
  id: string
  name: string | null
  /** `label`: the name of the fact, null when only its key says what it is. */
  items: { c: CollectedFact; label: string | null; key: string }[]
}
const lists = computed<List[]>(() => [
  ...(props.part.scalars.length ? [{ id: '', name: null, items: props.part.scalars.map((c) => ({ c, label: facts.text.scalarLabel(c.key), key: c.key })) }] : []),
  ...(entries.value ? props.part.families : []).flatMap((f) =>
    f.rows.map((r) => ({ id: `${f.base} ${r.index}`, name: facts.text.entryName(f.base, r.index, r), items: f.fields.flatMap((field) => (r.cells[field] ? [{ c: r.cells[field], label: facts.text.fieldLabel(f.base, field), key: field }] : [])) })),
  ),
])

const disputed = (c: CollectedFact) => h.value.agent.some((f) => f.conflict && f.collected_fact_id === c.id)
const collectedOf = (f: AgentFact) => (f.collected_fact_id ? h.value.collected.find((c) => c.id === f.collected_fact_id) : undefined)
const marks = (c: CollectedFact) => ({
  id: elementId(h.value, c.id),
  tabindex: -1,
  'data-testid': 'kb-collected-fact',
  'data-id': c.id,
  'data-key': c.key,
  'data-flag': disputed(c) ? 'warning' : undefined,
  'data-target': facts.target === factId(h.value, c.id) || undefined,
  'data-changed': facts.changed.has(factId(h.value, c.id)) || undefined,
})

/** The rows of a table a person reads at once; the others are one press away. */
const FIRST = 10
const all = ref<Record<string, boolean>>({})
const cut = (f: Family) => !facts.filtering && f.rows.length > FIRST + 2 && !f.rows.slice(FIRST).some((r) => Object.values(r.cells).some((c) => facts.target === factId(h.value, c.id)))
const rowsOf = (f: Family) => (cut(f) && !all.value[f.base] ? f.rows.slice(0, FIRST) : f.rows)

const cells = (r: FamilyRow) => Object.values(r.cells)
/** The key of a row without its field: what an agent asks for. */
const rowKey = (r: FamilyRow) => {
  const [field, f] = Object.entries(r.cells)[0]!
  return field ? f.key.slice(0, -field.length - 1) : f.key
}
const firstRead = (r: FamilyRow) => cells(r).reduce((n, c) => (!n || c.collected_at > n ? c.collected_at : n), '')
const percentOf = (field: string, c: CollectedFact | undefined) => (field === 'use_percent' && typeof c?.value === 'number' ? c.value : null)

// ---- what people and agents recorded

const CHANNELS = ['ssh', 'rdp', 'vnc', 'web', 'telnet', 'serial', 'local', 'other']
/** How the facts were learned: the channel, and the session where there was one. A person's entry has none. */
function channel(f: AgentFact, person: boolean): string {
  if (person && f.protocol === 'other' && !f.session) return ''
  const via = CHANNELS.includes(f.protocol) ? t(`kb.facts.channel.${f.protocol}`) : f.protocol
  return f.session ? t('kb.facts.inSession', { channel: via, session: f.session }) : via
}
const place = (r: Recording) => (r.first.system_id && !facts.system ? t('kb.notes.inSystem', { system: systemRow(r.first.system_id)?.name ?? shortId(r.first.system_id) }) : '')
/** Which value counts where a collector read another one. The file for agents shows the collected value; a connection uses what
 *  the person entered here. Whose word a person's fact from another core is, the page does not know, so nothing is said of it. */
const conflictHint = (f: AgentFact, person: boolean) => t(`kb.facts.${!person ? 'conflictHint' : f.origin ? 'conflictHintElsewhere' : 'conflictHintPerson'}`)
</script>

<template>
  <div class="fact-block" :data-host="h.host_id" :data-detail="detail || undefined">
    <h6 v-if="facts.system" class="fact-host"><Icon name="server" />{{ nameOf(h) }}</h6>

    <!-- What the collectors read -->
    <section v-if="part.collected.length" class="fact-part" :aria-labelledby="`${uid}-read`" data-testid="kb-facts-collected">
      <p :id="`${uid}-read`" class="fact-by">
        <span class="fact-by-who">{{ t('kb.facts.collectedTitle') }}</span>
        <span v-if="readAt" class="muted">{{ when(readAt) }}</span>
        <span v-if="incomplete" class="fact-warning" data-testid="kb-facts-incomplete"><Icon name="alert" />{{ t('kb.fact.incomplete') }}</span>
        <button type="button" class="btn-link fact-detail" :aria-expanded="detail" data-testid="kb-facts-detail" @click="detail = !detail">{{ t(detail ? 'kb.fact.detail.hide' : 'kb.fact.detail.show') }}</button>
      </p>
      <!-- The facts that stand alone; in the group of the ways in, the fields of each way under its name -->
      <div v-for="list in lists" :key="list.id" class="fact-entry">
        <p v-if="list.name" class="fact-entry-name">{{ list.name }}</p>
        <dl class="fact-list">
          <div v-for="{ c, label, key } in list.items" :key="c.id" class="fact" v-bind="marks(c)">
            <dt><template v-if="label">{{ label }}</template><KbKey v-else :name="key" /></dt>
            <dd>
              <span class="fact-value"><KbFactValue :fact="c" /></span>
              <span v-if="c.confidence === 'to_confirm'" class="fact-note muted" data-testid="kb-collected-to-confirm"><Icon name="question" />{{ t('kb.fact.unsure') }}</span>
              <span v-if="disputed(c)" class="fact-note fact-warning" data-testid="kb-collected-disputed"><Icon name="alert" />{{ t('kb.facts.disputed') }}</span>
              <span v-if="detail" class="fact-detail-line muted" data-testid="kb-fact-source"><KbKey v-if="label || key !== c.key" :name="c.key" /><span>{{ facts.text.sourceName(c.collector) }}</span><span>{{ t('kb.fact.detail.first', { time: when(c.collected_at) }) }}</span><span v-if="c.origin">{{ facts.text.imported(c.origin) }}</span></span>
            </dd>
          </div>
        </dl>
      </div>
      <!-- What comes once per thing: a table for each kind -->
      <div v-for="f in entries ? [] : part.families" :key="f.base" class="fact-table-box">
        <table class="fact-table" data-testid="kb-fact-table" :data-family="f.base">
          <caption>{{ facts.text.familyTitle(f.base) }} <span class="muted">{{ f.rows.length }}</span></caption>
          <thead>
            <tr>
              <th scope="col">{{ facts.text.indexLabel(f.base) }}</th>
              <th v-for="field in f.fields" :key="field" scope="col"><template v-if="facts.text.fieldLabel(f.base, field)">{{ facts.text.fieldLabel(f.base, field) }}</template><KbKey v-else :name="field" /></th>
              <template v-if="detail">
                <th scope="col">{{ t('kb.fact.detail.key') }}</th>
                <th scope="col">{{ t('kb.fact.detail.source') }}</th>
              </template>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in rowsOf(f)" :key="r.index" data-testid="kb-fact-row">
              <th scope="row"><template v-for="(p, i) in keyParts(r.index)" :key="i">{{ p }}<wbr /></template></th>
              <td v-for="field in f.fields" :key="field" :data-label="facts.text.fieldLabel(f.base, field) ?? field" v-bind="r.cells[field] ? marks(r.cells[field]) : {}">
                <template v-if="r.cells[field]">
                  <KbPercent v-if="percentOf(field, r.cells[field]) !== null" :percent="percentOf(field, r.cells[field])!" />
                  <KbFactValue v-else :fact="r.cells[field]" />
                  <span v-if="r.cells[field].confidence === 'to_confirm'" class="fact-note muted" data-testid="kb-collected-to-confirm"><Icon name="question" />{{ t('kb.fact.unsure') }}</span>
                  <span v-if="disputed(r.cells[field])" class="fact-note fact-warning" data-testid="kb-collected-disputed"><Icon name="alert" />{{ t('kb.facts.disputed') }}</span>
                </template>
              </td>
              <template v-if="detail">
                <td :data-label="t('kb.fact.detail.key')"><KbKey :name="rowKey(r)" /></td>
                <td :data-label="t('kb.fact.detail.source')" class="muted">{{ [...new Set(cells(r).map((c) => facts.text.sourceName(c.collector)))].join(', ') }}, {{ t('kb.fact.detail.first', { time: when(firstRead(r)) }) }}<template v-if="cells(r)[0]!.origin">, {{ facts.text.imported(cells(r)[0]!.origin!) }}</template></td>
              </template>
            </tr>
          </tbody>
        </table>
        <button v-if="cut(f)" type="button" class="btn btn-sm btn-quiet fact-more" :aria-expanded="Boolean(all[f.base])" data-testid="kb-fact-more" @click="all[f.base] = !all[f.base]">
          <Icon :name="all[f.base] ? 'chevronDown' : 'chevronRight'" />{{ all[f.base] ? t('kb.fact.fewer') : t('kb.fact.all', { n: f.rows.length }) }}
        </button>
      </div>
      <p v-if="unsure" class="field-hint">{{ t('kb.fact.unsureHint') }}</p>
    </section>

    <!-- What people and agents recorded -->
    <section v-for="r in part.recorded" :key="r.id" class="fact-part" :aria-labelledby="`${uid}-${r.id}`" :data-testid="`kb-facts-${r.person ? 'person' : 'agent'}`" :data-conflicts="r.conflicts || undefined">
      <p :id="`${uid}-${r.id}`" class="fact-by">
        <span class="fact-by-who"><Icon :name="r.person ? 'user' : 'agent'" />{{ t(`kb.facts.${r.person ? 'personTitle' : 'agentTitle'}`) }}</span>
        <span data-testid="kb-agent-fact-author">{{ authorText(t, te, r.first.author) }}</span>
        <span v-if="channel(r.first, r.person)" class="muted" data-testid="kb-agent-fact-channel">{{ channel(r.first, r.person) }}</span>
        <span class="muted">{{ dateOnly(r.first.recorded_at) }}</span>
        <span v-if="place(r)" class="muted">{{ place(r) }}</span>
        <span v-if="r.first.origin" class="muted" data-testid="kb-agent-fact-origin"><Icon name="cloud" />{{ facts.text.imported(r.first.origin) }}</span>
        <button v-if="!part.collected.length && r === part.recorded[0]" type="button" class="btn-link fact-detail" :aria-expanded="detail" data-testid="kb-facts-detail" @click="detail = !detail">{{ t(detail ? 'kb.fact.detail.hide' : 'kb.fact.detail.show') }}</button>
      </p>
      <dl class="fact-list">
        <div
          v-for="f in r.facts"
          :key="f.id"
          class="fact"
          :id="elementId(h, f.id)"
          tabindex="-1"
          :data-target="facts.target === factId(h, f.id) || undefined"
          :data-testid="r.person ? 'kb-person-fact' : 'kb-agent-fact'"
          :data-id="f.id"
          :data-key="f.key"
          :data-conflict="f.conflict || undefined"
          :data-changed="facts.changed.has(factId(h, f.id)) || undefined"
        >
          <dt>
            <template v-if="facts.text.label(f)">{{ facts.text.label(f) }}</template>
            <KbKey v-else :name="f.key" />
          </dt>
          <dd>
            <span class="fact-value" data-testid="kb-agent-fact-value"><KbFactValue :fact="f" /></span>
            <template v-if="f.conflict">
              {{ ' ' }}<StatusBadge tone="warning" icon="alert" data-testid="kb-agent-fact-conflict">{{ t('kb.facts.conflict') }}</StatusBadge>
              <div class="fact-dispute" data-testid="kb-agent-fact-dispute">
                <p v-if="collectedOf(f)"><span class="muted">{{ t('kb.facts.collectedValue') }}</span> <span class="fact-value"><KbFactValue :fact="collectedOf(f)!" /></span></p>
                <p class="field-hint">{{ conflictHint(f, r.person) }}</p>
                <button v-if="collectedOf(f)" type="button" class="btn-link" data-testid="kb-agent-fact-collected" :data-target="f.collected_fact_id" :aria-controls="elementId(h, f.collected_fact_id!)" @click="facts.showCollected(h, f)">{{ t('kb.facts.showCollected') }}</button>
              </div>
            </template>
            <span v-else-if="collectedOf(f) && !isClearedAccess(f.key, f.value)" class="fact-note muted" data-testid="kb-agent-fact-agrees"><Icon name="check" />{{ t('kb.facts.agrees') }}</span>
            <span v-if="detail" class="fact-detail-line muted" data-testid="kb-fact-source"><KbKey v-if="facts.text.label(f)" :name="f.key" /><span v-if="f.subject && f.subject !== 'other'" data-testid="kb-agent-fact-subject" :data-subject="f.subject">{{ facts.text.subjectName(f.subject) }}</span><span>{{ when(f.recorded_at) }}</span><span v-if="f.basis && !r.basis">{{ t('kb.facts.basis') }} {{ basisText(t, f) }}</span></span>
          </dd>
        </div>
      </dl>
      <p v-if="detail" class="fact-detail-line muted" data-testid="kb-fact-basis">
        <span v-if="r.basis">{{ t('kb.facts.basis') }} {{ basisText(t, r.first) }}</span>
        <span v-if="!r.person">{{ t('kb.fact.detail.conversation') }} <code class="fact-key">{{ r.first.author }}</code></span>
      </p>
    </section>
    <p v-if="hidden" class="fact-note muted" data-testid="kb-fact-redacted"><Icon name="key" />{{ t('kb.notes.redacted', { n: hidden }) }}</p>
  </div>
</template>
