<script setup lang="ts">
// The issues of every Beads database the stations uploaded (GET /api/manager/issues; an operator gets the issues their
// own devices uploaded). Two devices that hold a copy of the same database give two rows: the device is part of the row.
import type { IssueRow, Page } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const devices = useDevices()
const { systemOptions } = useDirectory()
const list = useListQuery({
  filters: ['q', 'status', 'priority', 'type', 'assignee', 'workspace', 'label', 'database', 'system', 'device', 'updated_from', 'updated_to', 'include_deleted'],
  until: ['updated_to'],
  sorts: ['updated_at', 'created_at', 'closed_at', 'priority', 'status', 'title', 'assignee', 'id'],
  defaultSort: 'updated_at',
  defaultOrder: 'desc',
  descendingFirst: ['updated_at', 'created_at', 'closed_at'],
})
const { data, state, detail, busy, reload } = useApi<Page<IssueRow>>(() => ({ path: '/api/manager/issues', query: list.apiQuery.value }), {
  announce: (page) => (page.total ? t('issues.found', { count: n(page.total) }) : t('issues.empty')),
})

const statuses = computed(() => ISSUE_STATUSES.map((value) => ({ value, label: label('issueStatus', value) })))
const priorities = [0, 1, 2, 3, 4].map((value) => ({ value: String(value), label: `P${value}` }))
const detailOf = (row: IssueRow) => `/issues/${segment(row.device?.id ?? '')}/${segment(row.database_id)}/${segment(row.issue_id)}`
</script>

<template>
  <div class="page">
    <PageHead :title="t('issues.title')" />

    <FilterForm :list="list" :label="t('issues.filters')" :more="['label', 'database', 'system', 'device', 'updated_from', 'updated_to', 'include_deleted']">
      <template #default="{ form }">
        <FieldText v-model="form.q" name="q" type="search" :label="t('issues.titleContains')" :span="2" />
        <FieldSelect v-model="form.status" name="status" :label="t('issues.status')" :options="statuses" />
        <FieldSelect v-model="form.priority" name="priority" :label="t('issues.priority')" :options="priorities" />
        <FieldText v-model="form.type" name="type" :label="t('issues.type')" />
        <FieldText v-model="form.assignee" name="assignee" :label="t('issues.assignee')" />
        <FieldWorkspace v-model="form.workspace" :hint="t('workspaces.hintIssues')" />
      </template>
      <template #more="{ form }">
        <FieldText v-model="form.label" name="label" :label="t('issues.label')" />
        <FieldText v-model="form.database" name="database" :label="t('issues.database')" :hint="t('issues.databaseHint')" mono :span="2" />
        <FieldText v-model="form.system" name="system" :label="t('common.system')" :hint="t('filters.identifier')" :suggestions="systemOptions" mono :span="2" />
        <FieldSelect v-model="form.device" name="device" :label="t('common.device')" :options="devices" :span="2" />
        <FieldText v-model="form.updated_from" name="updated_from" type="date" :label="t('issues.updatedFrom')" />
        <FieldText v-model="form.updated_to" name="updated_to" type="date" :label="t('issues.updatedTo')" />
        <FieldCheck v-model="form.include_deleted" name="include_deleted" :label="t('issues.includeDeleted')" />
      </template>
    </FilterForm>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :cleared="list.cleared.value" @retry="reload" />
    <template v-else-if="data">
      <div v-if="data.items.length" class="table-wrap">
        <table class="data-table wide" :aria-busy="busy">
          <caption>{{ t('issues.caption', { count: n(data.total) }) }}</caption>
          <thead>
            <tr>
              <SortHeader :list="list" column="id" :label="t('issues.issue')" />
              <SortHeader :list="list" column="title" :label="t('issues.titleCol')" />
              <SortHeader :list="list" column="status" :label="t('issues.status')" />
              <SortHeader :list="list" column="priority" :label="t('issues.priority')" />
              <th scope="col">{{ t('issues.type') }}</th>
              <SortHeader :list="list" column="assignee" :label="t('issues.assignee')" />
              <th scope="col">{{ t('issues.database') }}</th>
              <th scope="col">{{ t('common.device') }}</th>
              <SortHeader :list="list" column="updated_at" :label="t('issues.updated')" />
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in data.items" :key="`${row.device?.id}/${row.database_id}/${row.issue_id}`">
              <th scope="row" :data-label="t('issues.issue')"><NuxtLink :to="detailOf(row)"><code class="nowrap">{{ row.issue_id }}</code></NuxtLink></th>
              <td class="cell-text" :data-label="t('issues.titleCol')">
                <template v-if="row.title !== null">{{ row.title }}</template>
                <span v-else class="badge badge-warning"><AppIcon name="eye-off" /><span>{{ t('issues.withheld') }}</span></span>
                <span v-if="row.labels.length" class="tags cell-sub"><span v-for="tag in row.labels" :key="tag" class="tag">{{ tag }}</span></span>
              </td>
              <td :data-label="t('issues.status')">
                <span v-if="row.deleted" class="badge"><AppIcon name="x-circle" /><span>{{ t('issues.deleted') }}</span></span>
                <StateBadge v-else-if="row.status" group="issueStatus" :value="row.status" />
                <NoValue v-else />
              </td>
              <td :data-label="t('issues.priority')"><template v-if="row.priority !== null">P{{ row.priority }}</template><NoValue v-else /></td>
              <td :data-label="t('issues.type')"><template v-if="row.type">{{ row.type }}</template><NoValue v-else /></td>
              <td class="cell-text" :data-label="t('issues.assignee')"><template v-if="row.assignee">{{ row.assignee }}</template><NoValue v-else /></td>
              <td :data-label="t('issues.database')"><DatabaseRef :id="row.database_id" :system-id="row.system_id" :system-name="row.system_name" :system-hidden="row.system_name_hidden" :system-namesake="row.system_namesake" :system-workspace="row.system_workspace" :with-id="false" /></td>
              <td :data-label="t('common.device')"><NamedRef :value="row.device" :what="t('common.deviceId')" /></td>
              <td :data-label="t('issues.updated')"><TimeUtc :value="row.updated_at" minutes /></td>
            </tr>
          </tbody>
        </table>
      </div>
      <ListEmpty v-else-if="data.total === 0" :list="list" :empty="t('issues.empty')" :hint="t('issues.emptyHint')" />
      <ListPagination :list="list" :total="data.total" :page="data.page" :limit="data.limit" :shown="data.items.length" />
      <p class="muted">{{ t('common.timesUtc') }}</p>
    </template>
  </div>
</template>
