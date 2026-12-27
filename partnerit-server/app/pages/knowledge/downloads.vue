<script setup lang="ts">
// Who downloaded the description of which system, from which device and when (GET /api/manager/knowledge/downloads).
// A station downloads a description when it attaches a host to a system made on another station. An operator sees
// their own downloads.
import type { DownloadRow, Page } from '~/utils/api-types'

const { t, n } = useI18n()
const devices = useDevices()
const { systemOptions } = useDirectory()
const { me, everybody } = useSession()
/** What the list holds is said once the reader's role is known. */
const lead = computed(() => [t('knowledge.downloadsLead'), me.value && t(everybody.value ? 'knowledge.downloadsAll' : 'knowledge.downloadsOwn')].filter(Boolean).join(' '))
const empty = computed(() => t(everybody.value ? 'knowledge.downloadsEmpty' : 'knowledge.downloadsEmptyOwn'))
const list = useListQuery({ filters: ['system', 'device'], sorts: ['at'], defaultSort: 'at', defaultOrder: 'desc', descendingFirst: ['at'] })
const { data, state, detail, busy, reload } = useApi<Page<DownloadRow>>(() => ({ path: '/api/manager/knowledge/downloads', query: list.apiQuery.value }), {
  announce: (page) => (page.total ? t('knowledge.downloadsFound', { count: n(page.total) }) : empty.value),
})
const section = computed(() => ({ label: t('nav.knowledge'), views: KNOWLEDGE_VIEWS.map((view) => ({ to: view.to, label: t(view.label) })) }))
</script>

<template>
  <div class="page">
    <PageHead :title="t('knowledge.downloadsTitle')" :section="section" :lead="lead" />

    <FilterForm :list="list" :label="t('knowledge.downloadsFilters')">
      <template #default="{ form }">
        <FieldText v-model="form.system" name="system" :label="t('common.system')" :hint="t('filters.identifier')" :suggestions="systemOptions" mono :span="2" />
        <FieldSelect v-model="form.device" name="device" :label="t('common.device')" :options="devices" :span="2" />
      </template>
    </FilterForm>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :cleared="list.cleared.value" @retry="reload" />
    <template v-else-if="data">
      <div v-if="data.items.length" class="table-wrap">
        <table class="data-table" :aria-busy="busy">
          <caption>{{ t('knowledge.downloadsCaption', { count: n(data.total) }) }}</caption>
          <thead>
            <tr>
              <SortHeader :list="list" column="at" :label="t('knowledge.downloadedAt')" />
              <th scope="col">{{ t('common.user') }}</th>
              <th scope="col">{{ t('common.device') }}</th>
              <th scope="col">{{ t('common.system') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(row, index) in data.items" :key="`${row.at}/${row.device?.id}/${row.system_id}/${index}`">
              <td :data-label="t('knowledge.downloadedAt')"><TimeUtc :value="row.at" /></td>
              <td :data-label="t('common.user')"><NamedRef :value="row.user" :what="t('common.userId')" /></td>
              <td :data-label="t('common.device')"><NamedRef :value="row.device" :what="t('common.deviceId')" /></td>
              <td :data-label="t('common.system')"><SystemRef :id="row.system_id" :name="row.system_name" :namesake="row.system_namesake" :workspace="row.system_workspace" :with-id="false" /></td>
            </tr>
          </tbody>
        </table>
      </div>
      <ListEmpty v-else-if="data.total === 0" :list="list" :empty="empty" :hint="lead" />
      <ListPagination :list="list" :total="data.total" :page="data.page" :limit="data.limit" :shown="data.items.length" />
      <p class="muted">{{ t('common.timesUtc') }}</p>
    </template>
  </div>
</template>
