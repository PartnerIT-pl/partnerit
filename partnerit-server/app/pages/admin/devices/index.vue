<script setup lang="ts">
// The devices that have signed in (GET /api/admin/devices; administrator and manager). The server filters, sorts and
// pages the list; the state of the list lives in the address, like on every other list.
import type { AdminDevice, Page } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const { announce } = useAnnounce()
const list = useListQuery({ filters: ['q', 'state'], sorts: ['name', 'user', 'first_seen', 'last_seen'], defaultSort: 'last_seen', defaultOrder: 'desc', descendingFirst: ['first_seen', 'last_seen'] })
const { data, state, reload } = useApi<Page<AdminDevice>>(() => ({ path: '/api/admin/devices', query: list.apiQuery.value }))
const shown = computed(() => data.value?.items ?? [])
const total = computed(() => data.value?.total ?? 0)
watch(data, (page) => {
  if (page) announce(page.total ? t('devices.found', { count: n(page.total) }) : list.active.value.length ? t('filters.noMatch') : t('devices.empty'))
})
const states = computed(() => (['active', 'revoked'] as const).map((value) => ({ value, label: label('deviceState', value) })))
</script>

<template>
  <div class="page">
    <PageHead :title="t('devices.title')" :lead="t('devices.lead')" />

    <ViewState v-if="state !== 'ready'" :state="state" @retry="reload" />
    <template v-else-if="data">
      <FilterForm :list="list" :label="t('devices.filters')">
        <template #default="{ form }">
          <FieldText v-model="form.q" name="q" type="search" :label="t('devices.filter')" :span="2" />
          <FieldSelect v-model="form.state" name="state" :label="t('devices.state')" :options="states" />
        </template>
      </FilterForm>

      <DevicesTable v-if="shown.length" :devices="shown" :caption="t('devices.caption', { count: n(total) })" :list="list" users @changed="reload" />
      <ListEmpty v-else-if="total === 0" :list="list" :empty="t('devices.empty')" :hint="t('devices.emptyHint')" />
      <ListPagination :list="list" :total="total" :page="list.page.value" :limit="list.limit.value" :shown="shown.length" />
      <p v-if="shown.length" class="muted">{{ t('common.timesUtc') }}</p>
    </template>
  </div>
</template>
