<script setup lang="ts">
// Incidents of secret control: what the applications detected and what a person decided about it. The list reads
// GET /api/manager/incidents; an operator gets the incidents of their own devices from the same address.
import type { IncidentRow, Page } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const devices = useDevices()
const { systemOptions } = useDirectory()
const list = useListQuery({
  filters: ['state', 'from', 'to', 'rule', 'route', 'user', 'workspace', 'system', 'device', 'host', 'conversation', 'reached_model', 'reached_host', 'reached_disk'],
  until: ['to'],
  sorts: ['detected_at', 'received_at', 'state', 'rule', 'route', 'user'],
  defaultSort: 'detected_at',
  defaultOrder: 'desc',
  descendingFirst: ['detected_at', 'received_at'],
})
const { data, state, detail, busy, reload } = useApi<Page<IncidentRow>>(() => ({ path: '/api/manager/incidents', query: list.apiQuery.value }), {
  announce: (page) => (page.total ? t('incidents.found', { count: n(page.total) }) : t('incidents.empty')),
})

const options = (group: string, values: readonly string[]) => values.map((value) => ({ value, label: label(group, value) }))
const states = computed(() => options('incidentState', INCIDENT_STATES))
const routes = computed(() => options('route', INCIDENT_ROUTES))
const reach = computed(() => options('reach', REACH_VALUES))
const section = computed(() => ({ label: t('nav.incidents'), views: [{ to: '/incidents', label: t('incidents.list') }, { to: '/incidents/report', label: t('incidents.report') }] }))
/** The link of a row says what was found; for a reader who hears the links alone, also when. The identifier is on the incident's page. */
const detailOf = (row: IncidentRow) => `/incidents/${segment(row.device?.id ?? '')}/${segment(row.incident_id)}`
</script>

<template>
  <div class="page">
    <PageHead :title="t('incidents.title')" :section="section" />

    <FilterForm :list="list" :label="t('incidents.filters')" :more="['device', 'host', 'conversation', 'reached_model', 'reached_host', 'reached_disk']">
      <template #default="{ form }">
        <FieldSelect v-model="form.state" name="state" :label="t('incidents.state')" :options="states" />
        <FieldText v-model="form.from" name="from" type="date" :label="t('filters.from')" />
        <FieldText v-model="form.to" name="to" type="date" :label="t('filters.to')" />
        <FieldText v-model="form.rule" name="rule" :label="t('incidents.rule')" mono />
        <FieldSelect v-model="form.route" name="route" :label="t('incidents.route')" :options="routes" :span="2" />
        <FieldText v-model="form.user" name="user" :label="t('incidents.user')" />
        <FieldText v-model="form.system" name="system" :label="t('incidents.system')" :hint="t('filters.identifier')" :suggestions="systemOptions" mono :span="2" />
        <FieldWorkspace v-model="form.workspace" :hint="t('workspaces.hintRecords')" />
      </template>
      <template #more="{ form }">
        <FieldSelect v-model="form.device" name="device" :label="t('common.device')" :options="devices" :span="2" />
        <FieldText v-model="form.host" name="host" :label="t('incidents.hostOrRecord')" :hint="t('filters.identifier')" mono />
        <FieldText v-model="form.conversation" name="conversation" :label="t('incidents.conversation')" mono />
        <FieldSelect v-model="form.reached_model" name="reached_model" :label="t('incidents.reachedModel')" :options="reach" />
        <FieldSelect v-model="form.reached_host" name="reached_host" :label="t('incidents.reachedHost')" :options="reach" />
        <FieldSelect v-model="form.reached_disk" name="reached_disk" :label="t('incidents.reachedDisk')" :options="reach" />
      </template>
    </FilterForm>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :cleared="list.cleared.value" @retry="reload" />
    <template v-else-if="data">
      <div v-if="data.items.length" class="table-wrap">
        <table class="data-table wide incident-table" :aria-busy="busy">
          <caption>{{ t('incidents.caption', { count: n(data.total) }) }}</caption>
          <thead>
            <tr>
              <SortHeader :list="list" column="detected_at" :label="t('incidents.detected')" />
              <th scope="col">{{ t('incidents.incident') }}</th>
              <SortHeader :list="list" column="state" :label="t('incidents.state')" />
              <SortHeader :list="list" column="rule" :label="t('incidents.rule')" />
              <SortHeader :list="list" column="route" :label="t('incidents.route')" />
              <SortHeader :list="list" column="user" :label="t('incidents.user')" :note="t('common.device')" />
              <th scope="col">{{ t('incidents.toolAndSubject') }}</th>
              <th scope="col">{{ t('incidents.system') }}</th>
              <th scope="col">{{ t('incidents.reached') }}</th>
              <th scope="col" class="num">{{ t('incidents.occurrences') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in data.items" :key="`${row.device?.id}/${row.incident_id}`">
              <td :data-label="t('incidents.detected')"><TimeUtc :value="row.detected_at" /></td>
              <th scope="row" :data-label="t('incidents.incident')"><NuxtLink :to="detailOf(row)" class="incident-name"><PlainText :text="incidentWords(row, t, label)" /><span class="visually-hidden">, {{ utcTime(row.detected_at) }}</span></NuxtLink></th>
              <td :data-label="t('incidents.state')">
                <StateBadge group="incidentState" :value="row.state" />
                <span v-if="row.rejected_rule" class="cell-sub">{{ t('incidents.refusedBy') }} <code>{{ row.rejected_rule }}</code></span>
              </td>
              <td :data-label="t('incidents.rule')"><IncidentRule :rule="row.rule" :secret-type="row.secret_type" /><IncidentFormat :format="row.format" /></td>
              <td :data-label="t('incidents.route')"><template v-if="row.route">{{ label('route', row.route) }}</template><NoValue v-else /></td>
              <!-- The person, and under the name the device where it happened. -->
              <td :data-label="t('incidents.userAndDevice')">
                <span class="cell-lines incident-who">
                  <bdi v-if="row.user" class="whole"><PlainText :text="row.user" /></bdi><NoValue v-else />
                  <span class="muted whole"><NamedRef :value="row.device" :what="t('common.deviceId')" /></span>
                </span>
              </td>
              <!-- The tool, and under it the file or the command. -->
              <td :data-label="t('incidents.toolAndSubject')"><IncidentSubject :incident="row" brief /></td>
              <td :data-label="t('incidents.system')"><SystemRef :id="row.system" :name="row.system_name" :hidden="row.system_name_hidden" :namesake="row.system_namesake" :workspace="row.system_workspace" :with-id="false" /></td>
              <td :data-label="t('incidents.reached')"><IncidentReach :reached="row.state === 'rejected' ? null : row.reached" /></td>
              <td class="num" :data-label="t('incidents.occurrences')"><template v-if="row.occurrences !== null && row.state !== 'rejected'">{{ n(row.occurrences) }}</template><NoValue v-else /></td>
            </tr>
          </tbody>
        </table>
      </div>
      <ListEmpty v-else-if="data.total === 0" :list="list" :empty="t('incidents.empty')" :hint="t('incidents.emptyHint')" />
      <ListPagination :list="list" :total="data.total" :page="data.page" :limit="data.limit" :shown="data.items.length" />
      <p class="muted">{{ t('common.timesUtc') }}</p>
    </template>
  </div>
</template>
