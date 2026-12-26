<script setup lang="ts">
// What is known of one cluster or account in one system, as tables of things instead of keys: namespaces, workloads with what manages
// them, GitOps sources, host names, storage classes, EKS clusters, resources (app/utils/target-facts.ts sorts the facts). The
// list of facts further down the page has the same facts one by one, with the command and the time of each. The block is closed
// until it is asked for, except where it is the only one; its facts are read when it opens.
import type { Fact, HostRow } from '~/utils/api-types'

const props = defineProps<{ system: string; record: HostRow; open?: boolean }>()
const { t, n } = useI18n()
const { facts, total, state, load } = useRecordFacts(() => props.system, () => props.record.host_id)
const shown = ref(Boolean(props.open))
const contents = computed(() => contentsOf(facts.value))
const empty = computed(() => !contents.value.about.length && !contents.value.groups.length && !contents.value.other.length)
const newest = computed(() => facts.value.reduce<string | null>((at, fact) => (fact.collected_at && (!at || fact.collected_at > at) ? fact.collected_at : at), null))

const block = useTemplateRef<HTMLDetailsElement>('block')
onMounted(() => {
  if (shown.value) void load()
  // A link to the contents arrives before the system's answer does, so the browser had nothing to scroll to.
  if (useRoute().query.record === props.record.host_id) block.value?.scrollIntoView({ block: 'start' })
})
function toggled(event: Event) {
  shown.value = (event.target as HTMLDetailsElement).open
  if (shown.value) void load()
}

/** The columns of each table, by the property they show; a column that no row has a value for is left out. */
const COLUMNS: Record<Family, readonly string[]> = {
  ns: ['purpose', 'workload_count', 'host_count', 'exists'],
  workload: ['owner', '', 'containers'],
  gitops: ['', 'path', 'sync'],
  host: ['', 'via', 'class'],
  storageclass: ['', 'properties'],
  ingressclass: ['controller', 'default'],
  api: ['kinds'],
  eks: ['version', 'endpoint', 'created'],
  resource: ['tags'],
}
const has = (family: Family, row: ContentRow, column: string): boolean =>
  column === 'sync' ? syncOf(row.facts) !== null || syncOf(agentsView(row.facts)) !== null
  : column === 'properties' ? propertiesOf(row.facts).length > 0 || propertiesOf(agentsView(row.facts)).length > 0
  // Only an absence is worth a column: that a namespace exists is what the row says already.
  : column === 'exists' ? [row.facts, agentsView(row.facts)].some((facts) => facts.exists?.value === false)
  : row.facts[column] !== undefined
const groups = computed(() =>
  contents.value.groups.map(({ family, rows }) => ({
    family,
    rows,
    parted: rows.some((row) => row.part !== null),
    columns: COLUMNS[family].filter((column) => rows.some((row) => has(family, row, column))),
  })),
)
const columnLabel = (family: Family, column: string) => t(`knowledge.contents.column.${family}_${column || 'value'}`)
const nameOf = (family: Family, name: string) =>
  family === 'workload' ? workloadOf(name).name : family === 'gitops' ? managerOf(name).name : family === 'eks' ? name.slice('eks:cluster/'.length) : family === 'resource' ? resourceOf(name).name : name
const subOf = (family: Family, name: string) =>
  family === 'workload' ? workloadOf(name).kind : family === 'gitops' ? managerOf(name).tool : family === 'resource' ? resourceOf(name).service : null
/** The collectors write these words where a thing has no value that could be kept. */
const unknown = (value: unknown) => value === 'unknown' || value === 'unknown image' || value === 'no service'
/** The properties of a storage class, as the keys of their words. */
const propertiesOf = (facts: Record<string, Fact>): Array<'isDefault' | 'expandable'> => {
  const { isDefault, expandable } = storageClassOf(factText(facts['']?.value))
  return [...(isDefault ? (['isDefault'] as const) : []), ...(expandable ? (['expandable'] as const) : [])]
}
const syncWords = (facts: Record<string, Fact>) => (syncOf(facts) ? t(`knowledge.sync.${syncOf(facts)}`) : t('common.none'))
/** Whether what a column says would be another thing by the values an agent recorded. */
const differs = (row: ContentRow, say: (facts: Record<string, Fact>) => unknown) => JSON.stringify(say(row.facts)) !== JSON.stringify(say(agentsView(row.facts)))
/** The facts behind the columns that are drawn from more than one property. */
const SYNC = ['suspended', 'automated', 'self_heal'] as const
/** The access entries among the facts have a table of their own. */
const listed = computed(() => facts.value.filter((fact) => !fact.key.startsWith('access.')))
provide('sender-said', computed(() => oneSender(listed.value) !== null))
const aboutLabel = (key: string) => t(`knowledge.factName.${key.replace(/\./g, '_')}`)
</script>

<template>
  <details ref="block" class="record-contents panel" :data-record="record.host_id" :open="shown" @toggle="toggled">
    <summary>
      <AppIcon :name="recordIcon(record.kind)" />
      <strong>{{ recordLabel(record) }}</strong>{{ ' ' }}
      <span class="muted">{{ t('knowledge.contents.facts', { count: n(record.current_facts) }) }}</span>
    </summary>
    <p v-if="state === 'loading'" class="loading"><progress class="spinner" :aria-label="t('common.loading')" /><span aria-hidden="true">{{ t('common.loading') }}</span></p>
    <p v-else-if="state === 'error'" class="button-row">{{ t('state.error.title') }} <button type="button" class="button" @click="load">{{ t('common.retry') }}</button></p>
    <p v-else-if="state === 'ready' && empty" class="muted">{{ t('knowledge.contents.empty') }}</p>
    <div v-else-if="state === 'ready'" class="stack">
      <p class="muted">
        {{ t('knowledge.contents.read') }} <TimeUtc :value="newest" minutes zone />
        <template v-if="total > facts.length">{{ t('knowledge.contents.cut', { shown: n(facts.length), total: n(total) }) }}</template>
      </p>
      <SenderHint :facts="listed" />
      <div v-if="contents.about.length" class="facts">
        <dl>
          <template v-for="fact in contents.about" :key="fact.fact_id">
            <dt>{{ aboutLabel(fact.key) }}</dt>
            <dd><template v-if="fact.key === 'k8s.cloud.record' && typeof fact.value === 'string'"><HostRef :id="fact.value" :with-id="false" /><FactSender :facts="[fact]" /></template><ContentValue v-else :fact="fact" /></dd>
          </template>
        </dl>
      </div>
      <div v-for="group in groups" :key="group.family" class="table-wrap" :data-family="group.family">
        <table class="data-table">
          <caption><strong>{{ t(`knowledge.contents.title.${group.family}`) }}</strong> <span class="count">{{ n(group.rows.length) }}</span></caption>
          <thead>
            <tr>
              <th v-if="group.parted" scope="col">{{ group.family === 'eks' || group.family === 'resource' ? t('knowledge.contents.region') : t('knowledge.contents.namespace') }}</th>
              <th scope="col">{{ t(`knowledge.contents.name.${group.family}`) }}</th>
              <th v-for="column in group.columns" :key="column" scope="col">{{ columnLabel(group.family, column) }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in group.rows" :key="row.id">
              <td v-if="group.parted" :data-label="group.family === 'eks' || group.family === 'resource' ? t('knowledge.contents.region') : t('knowledge.contents.namespace')"><code dir="ltr"><PlainText :text="row.part ?? ''" /></code></td>
              <th scope="row" :data-label="t(`knowledge.contents.name.${group.family}`)">
                <code class="fact-value" dir="ltr"><PlainText :text="nameOf(group.family, row.name)" /></code>
                <span v-if="subOf(group.family, row.name)" class="cell-sub"><PlainText :text="subOf(group.family, row.name)!" /></span>
              </th>
              <td v-for="column in group.columns" :key="column" :data-label="columnLabel(group.family, column)">
                <span v-if="column === 'sync'" class="cell-lines">
                  <span v-if="syncOf(row.facts)">{{ syncWords(row.facts) }}</span><NoValue v-else />
                  <FactNotes :facts="SYNC.map((field) => row.facts[field])" :differs="differs(row, syncOf)">{{ syncWords(agentsView(row.facts)) }}</FactNotes>
                </span>
                <span v-else-if="column === 'exists' && typeof (row.facts.exists?.value ?? true) === 'boolean'" class="cell-lines">
                  <span v-if="row.facts.exists?.value === false" class="badge badge-warning"><AppIcon name="alert" /><span>{{ t('knowledge.contents.missing') }}</span></span>
                  <template v-else>{{ t('common.yes') }}</template>
                  <FactNotes :facts="[row.facts.exists]" :differs="Boolean(row.facts.exists?.conflict)"><FactValue :value="row.facts.exists?.agent?.value" /></FactNotes>
                </span>
                <span v-else-if="column === 'properties'" class="cell-lines">
                  <span v-for="property in propertiesOf(row.facts)" :key="property">{{ t(`knowledge.contents.${property}`) }}</span>
                  <NoValue v-if="!propertiesOf(row.facts).length" />
                  <FactNotes v-if="has('storageclass', row, 'properties')" :facts="[row.facts['']]" :differs="differs(row, propertiesOf)">{{ propertiesOf(agentsView(row.facts)).map((property) => t(`knowledge.contents.${property}`)).join(', ') || t('common.none') }}</FactNotes>
                </span>
                <span v-else-if="!row.facts[column] || unknown(row.facts[column]!.value)" class="cell-lines">
                  <NoValue :text="t('knowledge.contents.unknown')" />
                  <FactNotes :facts="[row.facts[column]]" :differs="Boolean(row.facts[column]?.conflict)"><FactValue :value="row.facts[column]?.agent?.value" /></FactNotes>
                </span>
                <ContentValue v-else :fact="row.facts[column]!" :as="column === 'owner' ? 'manager' : group.family === 'storageclass' ? 'driver' : undefined" />
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="contents.other.length" class="facts">
        <h3>{{ t('knowledge.contents.other') }}</h3>
        <dl>
          <template v-for="fact in contents.other" :key="fact.fact_id">
            <dt><DottedName :value="fact.key" /></dt>
            <dd><ContentValue :fact="fact" /></dd>
          </template>
        </dl>
      </div>
    </div>
  </details>
</template>
