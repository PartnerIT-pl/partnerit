<script setup lang="ts">
// The devices that have signed in (GET /api/admin/devices; administrator and manager). The endpoint gives every device
// at once, newest activity first, and neither filters nor pages: the filter, the order and the pages are worked out in
// the browser and live in the address, like on every other list.
import type { AdminDevice } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const { announce } = useAnnounce()
const list = useListQuery({ filters: ['q', 'state'], sorts: ['name', 'user', 'first_seen', 'last_seen'], defaultSort: 'last_seen', defaultOrder: 'desc', descendingFirst: ['first_seen', 'last_seen'] })
const { data, state, reload } = useApi<AdminDevice[]>(() => ({ path: '/api/admin/devices' }))
/** The words of the user cell, for the text filter: a deleted user is found by the label and the stored identifier. */
function userText(device: AdminDevice): string {
  if (device.userName === null) return device.userId ? `${t('devices.deletedUser')} ${device.userId}` : ''
  return `${device.userName} ${device.userEmail ?? ''}`
}
const { filtered, shown } = useLocalList(list, () => data.value ?? [], {
  match: (device, values) => holds(`${device.name} ${userText(device)} ${device.id}`, values.q ?? '') && (!values.state || deviceStateOf(device) === values.state),
  keys: { name: (device) => device.name, user: (device) => device.userName, first_seen: (device) => device.firstSeenAt, last_seen: (device) => device.lastSeenAt },
  // In the order by user, the devices of deleted users come after the named users, each former user's devices together.
  absent: { user: (device) => device.userId ?? '' },
})
watch([state, () => JSON.stringify(list.values.value)], () => {
  if (state.value === 'ready') announce(filtered.value.length ? t('devices.found', { count: n(filtered.value.length) }) : data.value?.length ? t('filters.noMatch') : t('devices.empty'))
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

      <DevicesTable v-if="shown.length" :devices="shown" :caption="t('devices.caption', { count: n(filtered.length) })" :list="list" users @changed="reload" />
      <ListEmpty v-else-if="filtered.length === 0" :list="list" :empty="t('devices.empty')" :hint="t('devices.emptyHint')" />
      <ListPagination :list="list" :total="filtered.length" :page="list.page.value" :limit="list.limit.value" :shown="shown.length" />
      <p v-if="shown.length" class="muted">{{ t('common.timesUtc') }}</p>
    </template>
  </div>
</template>
