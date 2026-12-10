<script setup lang="ts">
// The state of the hash chain of every device that uploaded audit records (GET /api/manager/audit/chains): continuous,
// or broken at a record. A break does not stop the stream, so the records after it are stored and can be opened.
import type { ChainRow, Page } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const list = useListQuery({ filters: ['broken'], sorts: ['device', 'stored'], defaultSort: 'device', defaultOrder: 'asc', descendingFirst: ['stored'] })
const { data, state, detail, busy, reload } = useApi<Page<ChainRow>>(() => ({ path: '/api/manager/audit/chains', query: list.apiQuery.value }), {
  announce: (page) => (page.total ? t('audit.chainsFound', { count: n(page.total) }) : t('audit.chainsEmpty')),
})
const section = computed(() => ({ label: t('nav.audit'), views: [{ to: '/audit', label: t('audit.records') }, { to: '/audit/chains', label: t('audit.chains') }] }))
const recordOf = (row: ChainRow, number: number) => `/audit/${segment(row.device?.id ?? '')}/${number}`
</script>

<template>
  <div class="page">
    <PageHead :title="t('audit.chainsTitle')" :section="section" :lead="t('audit.chainsLead')" />

    <FilterForm :list="list" :label="t('audit.chainsFilters')">
      <template #default="{ form }">
        <FieldCheck v-model="form.broken" name="broken" :label="t('audit.onlyBroken')" />
      </template>
    </FilterForm>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :cleared="list.cleared.value" @retry="reload" />
    <template v-else-if="data">
      <div v-if="data.items.length" class="table-wrap">
        <table class="data-table wide" :aria-busy="busy">
          <caption>{{ t('audit.chainsCaption', { count: n(data.total) }) }}</caption>
          <thead>
            <tr>
              <SortHeader :list="list" column="device" :label="t('common.device')" />
              <th scope="col">{{ t('audit.owner') }}</th>
              <th scope="col">{{ t('audit.chainState') }}</th>
              <SortHeader :list="list" column="stored" :label="t('audit.stored')" numeric />
              <th scope="col" class="num">{{ t('audit.continuousTo') }}</th>
              <th scope="col">{{ t('audit.breaks') }}</th>
              <th scope="col">{{ t('audit.head') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in data.items" :key="row.device?.id">
              <th scope="row" :data-label="t('common.device')">
                <NamedRef :value="row.device" :what="t('common.deviceId')" />
                <NuxtLink v-if="row.device" class="cell-sub" :to="{ path: '/audit', query: { device: row.device.id } }">{{ t('audit.showRecords') }}</NuxtLink>
              </th>
              <td :data-label="t('audit.owner')"><NamedRef :value="row.owner" :what="t('common.userId')" /></td>
              <td :data-label="t('audit.chainState')">
                <StateBadge v-if="row.intact" group="chain" value="intact" />
                <StateBadge v-else group="chain" value="broken">{{ t('audit.broken', { number: row.breaks[0]?.number ?? row.continuous_to + 1 }) }}</StateBadge>
              </td>
              <td class="num" :data-label="t('audit.stored')">{{ n(row.stored) }}</td>
              <td class="num" :data-label="t('audit.continuousTo')">{{ n(row.continuous_to) }}</td>
              <td :data-label="t('audit.breaks')">
                <ul v-if="row.breaks.length" class="plain-list">
                  <li v-for="found in row.breaks.slice(0, 5)" :key="found.number">
                    <NuxtLink :to="recordOf(row, found.number)">{{ t('audit.breakAt', { number: found.number, reason: label('chainBreak', found.reason) }) }}</NuxtLink>
                  </li>
                  <li v-if="row.break_count > 5" class="muted">{{ t('audit.moreBreaks', { count: n(row.break_count - 5) }) }}</li>
                </ul>
                <NoValue v-else />
              </td>
              <td :data-label="t('audit.head')"><CopyValue v-if="row.head" :value="row.head" :what="t('audit.headWhat')" short /><NoValue v-else /></td>
            </tr>
          </tbody>
        </table>
      </div>
      <ListEmpty v-else-if="data.total === 0" :list="list" :empty="t('audit.chainsEmpty')" :hint="t('audit.emptyHint')" />
      <ListPagination :list="list" :total="data.total" :page="data.page" :limit="data.limit" :shown="data.items.length" />
    </template>
  </div>
</template>
