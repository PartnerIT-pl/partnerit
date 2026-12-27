<script setup lang="ts">
// The audit records the stations uploaded: what agents and people did through the application
// (GET /api/manager/audit; an operator gets the records of their own devices from the same address).
import type { AuditRow, Page } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const devices = useDevices()
const { systemOptions } = useDirectory()
const list = useListQuery({
  filters: ['from', 'to', 'kind', 'user', 'device', 'outcome', 'workspace', 'tool', 'conversation', 'session', 'system', 'host', 'server'],
  until: ['to'],
  sorts: ['ts', 'received_at', 'kind', 'user', 'device'],
  defaultSort: 'ts',
  defaultOrder: 'desc',
  descendingFirst: ['ts', 'received_at'],
})
const { data, state, detail, busy, reload } = useApi<Page<AuditRow>>(() => ({ path: '/api/manager/audit', query: list.apiQuery.value }), {
  announce: (page) => (page.total ? t('audit.found', { count: n(page.total) }) : t('audit.empty')),
})

const kinds = computed(() => AUDIT_KINDS.map((value) => ({ value, label: label('auditKind', value) })))
const outcomes = computed(() => AUDIT_OUTCOMES.map((value) => ({ value, label: label('outcome', value) })))
const section = computed(() => auditSection(t))
/** The core the list is filtered by: its delegated sign-ins are kept apart from its audit log, and linked from here. */
const filteredDevice = computed(() => list.values.value.device || null)
/** Where the core of a record runs: its host, or its instance when it reported no host. */
const coreWhere = (core: NonNullable<AuditRow['core']>) => core.host ?? core.instance ?? ''
const detailOf = (row: AuditRow) => `/audit/${segment(row.device?.id ?? '')}/${row.number}`
</script>

<template>
  <div class="page">
    <PageHead :title="t('audit.title')" :section="section" />

    <FilterForm :list="list" :label="t('audit.filters')" :more="['tool', 'conversation', 'session', 'system', 'host', 'server']">
      <template #default="{ form }">
        <FieldText v-model="form.from" name="from" type="date" :label="t('filters.from')" />
        <FieldText v-model="form.to" name="to" type="date" :label="t('filters.to')" />
        <FieldText v-model="form.kind" name="kind" :label="t('audit.kind')" :suggestions="kinds" mono />
        <FieldText v-model="form.user" name="user" :label="t('audit.user')" />
        <FieldSelect v-model="form.device" name="device" :label="t('common.device')" :options="devices" :span="2" />
        <FieldSelect v-model="form.outcome" name="outcome" :label="t('audit.outcome')" :options="outcomes" />
        <FieldWorkspace v-model="form.workspace" :hint="t('workspaces.hintRecords')" />
      </template>
      <template #more="{ form }">
        <FieldText v-model="form.tool" name="tool" :label="t('audit.tool')" mono />
        <FieldText v-model="form.conversation" name="conversation" :label="t('audit.conversation')" mono />
        <FieldText v-model="form.session" name="session" :label="t('audit.session')" mono />
        <FieldText v-model="form.system" name="system" :label="t('common.system')" :hint="t('filters.identifier')" :suggestions="systemOptions" mono :span="2" />
        <FieldText v-model="form.host" name="host" :label="t('incidents.hostOrRecord')" :hint="t('filters.identifier')" mono />
        <FieldText v-model="form.server" name="server" :label="t('audit.server')" mono />
      </template>
    </FilterForm>

    <p v-if="filteredDevice" class="muted" data-device-delegations>
      {{ t('audit.delegationsApart') }} <NuxtLink :to="{ path: '/audit/delegations', query: { device: filteredDevice } }">{{ t('audit.delegationsOfDevice') }}</NuxtLink>
    </p>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :cleared="list.cleared.value" @retry="reload" />
    <template v-else-if="data">
      <div v-if="data.items.length" class="table-wrap">
        <table class="data-table wide" :aria-busy="busy">
          <caption>{{ t('audit.caption', { count: n(data.total) }) }}</caption>
          <thead>
            <tr>
              <SortHeader :list="list" column="ts" :label="t('audit.time')" />
              <th scope="col" class="num">{{ t('audit.record') }}</th>
              <SortHeader :list="list" column="kind" :label="t('audit.kind')" />
              <th scope="col">{{ t('audit.outcome') }}</th>
              <SortHeader :list="list" column="user" :label="t('audit.user')" />
              <th scope="col">{{ t('audit.tool') }}</th>
              <th scope="col">{{ t('audit.server') }}</th>
              <th scope="col">{{ t('common.system') }}</th>
              <SortHeader :list="list" column="device" :label="t('common.device')" />
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in data.items" :key="`${row.device?.id}/${row.number}`">
              <td :data-label="t('audit.time')"><TimeUtc :value="row.ts ?? row.received_at" /></td>
              <th scope="row" class="num" :data-label="t('audit.record')"><NuxtLink :to="detailOf(row)" :aria-label="t('audit.one', { number: row.number, device: row.device?.name ?? row.device?.id ?? '' })">{{ row.number }}</NuxtLink></th>
              <td :data-label="t('audit.kind')">
                <PlainText v-if="row.kind" :text="label('auditKind', row.kind)" />
                <ContentMark :withheld="row.withheld" :rejected-rule="row.rejected_rule" />
                <NoValue v-if="!row.kind && !row.withheld && !row.rejected_rule" />
              </td>
              <td :data-label="t('audit.outcome')"><StateBadge v-if="row.outcome" group="outcome" :value="row.outcome" plain /><NoValue v-else /></td>
              <td class="cell-text" :data-label="t('audit.user')"><bdi v-if="row.user"><PlainText :text="row.user" /></bdi><NoValue v-else /></td>
              <td :data-label="t('audit.tool')"><code v-if="row.tool" dir="ltr"><PlainText :text="row.tool" /></code><NoValue v-else /></td>
              <td :data-label="t('audit.server')"><code v-if="row.server" dir="ltr"><PlainText :text="row.server" /></code><NoValue v-else /></td>
              <td :data-label="t('common.system')"><SystemRef :id="row.system" :name="row.system_name" :hidden="row.system_name_hidden" :namesake="row.system_namesake" :workspace="row.system_workspace" :with-id="false" /></td>
              <td :data-label="t('common.device')">
                <NamedRef :value="row.device" :what="t('common.deviceId')" />
                <!-- The core that wrote the record, as the core reported it: where it runs and as whom. -->
                <span v-if="row.core && coreWhere(row.core)" class="cell-sub" data-core>{{ row.core.account ? t('audit.coreOnAs', { where: coreWhere(row.core), account: row.core.account }) : t('audit.coreOn', { where: coreWhere(row.core) }) }}</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <ListEmpty v-else-if="data.total === 0" :list="list" :empty="t('audit.empty')" :hint="t('audit.emptyHint')" />
      <ListPagination :list="list" :total="data.total" :page="data.page" :limit="data.limit" :shown="data.items.length" />
      <p class="muted">{{ t('common.timesUtc') }}</p>
    </template>
  </div>
</template>
