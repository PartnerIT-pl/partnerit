<script setup lang="ts">
// The incidents report: counts for a period by state, rule, route, user and system (GET /api/manager/incidents/summary).
// It is made to be read at a glance and to be printed: plain tables with a bar for the share, the period and the filters
// written out in words, and every row a link to the same incidents in the list.
import type { RouteLocationRaw } from 'vue-router'
import type { Count, IncidentSummary } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const devices = useDevices()
const { systemOptions, systemName } = useDirectory()
const FILTERS = ['from', 'to', 'state', 'rule', 'route', 'user', 'system', 'device'] as const
const list = useListQuery({ filters: FILTERS, until: ['to'], sorts: [], defaultSort: '', defaultOrder: 'desc' })
const { data, state, detail, reload } = useApi<IncidentSummary>(() => ({ path: '/api/manager/incidents/summary', query: list.filterQuery.value }), {
  announce: (summary) => t('incidents.total', { count: n(summary.total) }),
})

const options = (group: string, values: string[]) => values.map((value) => ({ value, label: label(group, value) }))
const states = computed(() => options('incidentState', ['open', 'confirmed', 'dismissed', 'rejected']))
const routes = computed(() => options('route', ['tool_result', 'command', 'claude_code_tool', 'copilot_tool', 'user_prompt']))
const section = computed(() => ({ label: t('nav.incidents'), views: [{ to: '/incidents', label: t('incidents.list') }, { to: '/incidents/report', label: t('incidents.report') }] }))

const generated = ref('')
watch(data, () => (generated.value = utcTime(new Date().toISOString(), false)))

const period = computed(() => {
  const { from, to } = list.values.value
  if (!from && !to) return t('incidents.periodAll')
  return [from ? t('incidents.periodFrom', { from }) : '', to ? t('incidents.periodTo', { to }) : ''].filter(Boolean).join(' ')
})
/** The filters other than the period, in words, so that a printed report says what it covers. */
const scope = computed(() => {
  const values = list.values.value
  const parts: string[] = []
  if (values.state) parts.push(`${t('incidents.state')}: ${label('incidentState', values.state)}`)
  if (values.rule) parts.push(`${t('incidents.rule')}: ${values.rule}`)
  if (values.route) parts.push(`${t('incidents.route')}: ${label('route', values.route)}`)
  if (values.user) parts.push(`${t('incidents.user')}: ${values.user}`)
  if (values.system) parts.push(`${t('incidents.system')}: ${systemOptions.value.find((system) => system.value === values.system)?.label ?? values.system}`)
  if (values.device) parts.push(`${t('common.device')}: ${devices.value.find((device) => device.value === values.device)?.label ?? values.device}`)
  return parts
})

const countOf = (counts: Count[] | undefined, key: string) => counts?.find((entry) => entry.key === key)?.count ?? 0
const unchecked = computed(() => countOf(data.value?.by_rule, UNCHECKED_RULE))
const refused = computed(() => countOf(data.value?.by_state, 'rejected'))
const detections = computed(() => Math.max(0, (data.value?.total ?? 0) - unchecked.value - refused.value))
const share = (count: number) => (data.value?.total ? (count / data.value.total) * 100 : 0)
const percent = (count: number) => `${n(Math.round(share(count) * 10) / 10)} %`

/** The same incidents in the list: the filters of the report with one more. */
function inList(name: string, key: string): RouteLocationRaw {
  const query: Record<string, string> = {}
  for (const filter of FILTERS) if (list.values.value[filter]) query[filter] = list.values.value[filter]
  query[name] = key
  return { path: '/incidents', query }
}

const tables = computed(() =>
  data.value
    ? ([
        { id: 'state', title: t('incidents.byState'), head: t('incidents.state'), rows: data.value.by_state },
        { id: 'rule', title: t('incidents.byRule'), head: t('incidents.rule'), rows: data.value.by_rule },
        { id: 'route', title: t('incidents.byRoute'), head: t('incidents.route'), rows: data.value.by_route },
        { id: 'user', title: t('incidents.byUser'), head: t('incidents.user'), rows: data.value.by_user },
        { id: 'system', title: t('incidents.bySystem'), head: t('incidents.system'), rows: data.value.by_system },
      ] as const)
    : [],
)

const print = () => window.print()
</script>

<template>
  <div class="page">
    <PageHead :title="t('incidents.reportTitle')" :section="section">
      <template #actions>
        <button type="button" class="button" @click="print"><AppIcon name="print" />{{ t('incidents.print') }}</button>
      </template>
    </PageHead>

    <FilterForm :list="list" :label="t('incidents.reportFilters')" :more="['rule', 'route', 'user', 'system', 'device']">
      <template #default="{ form }">
        <FieldText v-model="form.from" name="from" type="date" :label="t('filters.from')" />
        <FieldText v-model="form.to" name="to" type="date" :label="t('filters.to')" />
        <FieldSelect v-model="form.state" name="state" :label="t('incidents.state')" :options="states" />
      </template>
      <template #more="{ form }">
        <FieldText v-model="form.rule" name="rule" :label="t('incidents.rule')" mono />
        <FieldSelect v-model="form.route" name="route" :label="t('incidents.route')" :options="routes" />
        <FieldText v-model="form.user" name="user" :label="t('incidents.user')" />
        <FieldText v-model="form.system" name="system" :label="t('incidents.system')" :hint="t('filters.identifier')" :suggestions="systemOptions" mono :span="2" />
        <FieldSelect v-model="form.device" name="device" :label="t('common.device')" :options="devices" :span="2" />
      </template>
    </FilterForm>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :cleared="list.cleared.value" @retry="reload" />
    <template v-else-if="data">
      <section class="panel facts" aria-labelledby="report-summary" data-report-summary>
        <h2 id="report-summary">{{ t('incidents.summary') }}</h2>
        <dl>
          <dt>{{ t('incidents.period') }}</dt>
          <dd>{{ period }} <span class="muted">(UTC)</span></dd>
          <template v-if="scope.length">
            <dt>{{ t('incidents.scope') }}</dt>
            <dd>{{ scope.join('; ') }}</dd>
          </template>
          <dt>{{ t('incidents.count') }}</dt>
          <dd>
            <strong>{{ n(data.total) }}</strong>
            <template v-if="data.total">
              <span class="report-totals">
                <span>{{ t('incidents.detections', { count: n(detections) }) }}</span>
                <span v-if="unchecked">{{ t('incidents.notChecked', { count: n(unchecked) }) }}</span>
                <span v-if="refused">{{ t('incidents.refusedCount', { count: n(refused) }) }}</span>
              </span>
            </template>
          </dd>
          <dt>{{ t('incidents.occurrencesLabel') }}</dt>
          <dd>{{ n(data.occurrences) }}</dd>
          <dt>{{ t('incidents.generatedLabel') }}</dt>
          <dd>{{ generated }} UTC</dd>
        </dl>
        <p class="muted">{{ t('incidents.reportScope') }}</p>
      </section>

      <ListEmpty v-if="data.total === 0" :list="list" :empty="t('incidents.reportEmpty')" :hint="t('incidents.reportEmptyHint')" :no-match="t('incidents.reportEmpty')" />
      <div v-else class="report-grid">
        <section v-for="table in tables" :key="table.id" class="section" :aria-labelledby="`report-${table.id}`">
          <div class="table-wrap">
            <table class="data-table keep" :data-report="table.id">
              <caption :id="`report-${table.id}`">{{ table.title }}</caption>
              <thead>
                <tr>
                  <th scope="col">{{ table.head }}</th>
                  <th scope="col" class="num">{{ t('incidents.count') }}</th>
                  <th scope="col" class="num">{{ t('incidents.share') }}</th>
                  <th scope="col" class="bar-cell"><span class="visually-hidden">{{ t('incidents.shareBar') }}</span></th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="row in table.rows" :key="String(row.key)">
                  <th scope="row">
                    <span v-if="row.key === null" class="muted">{{ t('incidents.noKey') }}</span>
                    <NuxtLink v-else :to="inList(table.id, row.key)" :title="t('incidents.showInList')">
                      <StateBadge v-if="table.id === 'state'" group="incidentState" :value="row.key" plain />
                      <IncidentRule v-else-if="table.id === 'rule'" :rule="row.key" />
                      <template v-else-if="table.id === 'route'">{{ label('route', row.key) }}</template>
                      <template v-else-if="table.id === 'system'">
                        <template v-if="row.key === UNASSIGNED_SYSTEM">{{ t('knowledge.unassigned') }}</template>
                        <template v-else-if="systemName(row.key)">{{ systemName(row.key) }}</template>
                        <code v-else>{{ row.key }}</code>
                      </template>
                      <template v-else>{{ row.key }}</template>
                    </NuxtLink>
                  </th>
                  <td class="num">{{ n(row.count) }}</td>
                  <td class="num">{{ percent(row.count) }}</td>
                  <td class="bar-cell" aria-hidden="true"><span class="bar"><span :style="{ '--share': `${share(row.count)}%` }" /></span></td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </template>
  </div>
</template>
