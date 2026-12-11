<script setup lang="ts">
// The delegated sign-ins (GET /api/manager/delegations; an operator gets those of their own user from the same address):
// a core that was signed in asked the server for a one-time code that signs another core of the same user in. These
// are events of the server, not records of a core's audit log, so they are a list of their own in the audit section,
// linked from the audit records of a core and from the list of devices.
import type { DelegationRow, NamedDevice, Page } from '~/utils/api-types'

const { t, n } = useI18n()
const devices = useDevices()
const list = useListQuery({
  filters: ['from', 'to', 'device', 'state'],
  until: ['to'],
  sorts: ['created_at', 'redeemed_at'],
  defaultSort: 'created_at',
  defaultOrder: 'desc',
  descendingFirst: ['created_at', 'redeemed_at'],
})
const { data, state, detail, busy, reload } = useApi<Page<DelegationRow>>(() => ({ path: '/api/manager/delegations', query: list.apiQuery.value }), {
  announce: (page) => (page.total ? t('delegations.found', { count: n(page.total) }) : t('delegations.empty')),
})
const states = computed(() => (['redeemed', 'unredeemed'] as const).map((value) => ({ value, label: t(`delegations.state.${value}`) })))
const section = computed(() => auditSection(t))
/** Where a core runs as it reported at registration: host, and the account when it gave one. */
const where = (core: NamedDevice) => (core.host ? (core.account ? t('delegations.onAs', { host: core.host, account: core.account }) : t('delegations.on', { host: core.host })) : '')
</script>

<template>
  <div class="page">
    <PageHead :title="t('delegations.title')" :section="section" :lead="t('delegations.lead')" />

    <FilterForm :list="list" :label="t('delegations.filters')">
      <template #default="{ form }">
        <FieldText v-model="form.from" name="from" type="date" :label="t('filters.from')" />
        <FieldText v-model="form.to" name="to" type="date" :label="t('filters.to')" />
        <FieldSelect v-model="form.device" name="device" :label="t('delegations.device')" :options="devices" :span="2" />
        <FieldSelect v-model="form.state" name="state" :label="t('delegations.redeemed')" :options="states" />
      </template>
    </FilterForm>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :cleared="list.cleared.value" @retry="reload" />
    <template v-else-if="data">
      <div v-if="data.items.length" class="table-wrap">
        <table class="data-table wide" :aria-busy="busy">
          <caption>{{ t('delegations.caption', { count: n(data.total) }) }}</caption>
          <thead>
            <tr>
              <SortHeader :list="list" column="created_at" :label="t('delegations.issued')" />
              <th scope="col">{{ t('delegations.fromCore') }}</th>
              <th scope="col">{{ t('delegations.toCore') }}</th>
              <th scope="col">{{ t('delegations.user') }}</th>
              <SortHeader :list="list" column="redeemed_at" :label="t('delegations.redeemed')" />
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in data.items" :key="row.id" :data-delegation="row.id">
              <th scope="row" :data-label="t('delegations.issued')"><TimeUtc :value="row.created_at" /></th>
              <td v-for="side in (['from', 'to'] as const)" :key="side" :data-label="t(side === 'from' ? 'delegations.fromCore' : 'delegations.toCore')" :data-side="side">
                <NamedRef :value="row[side]" :what="t('common.deviceId')" />
                <span v-if="row[side] && where(row[side]!)" class="cell-sub cell-text">{{ where(row[side]!) }}</span>
              </td>
              <td :data-label="t('delegations.user')"><NamedRef :value="row.user" :what="t('common.userId')" /></td>
              <td :data-label="t('delegations.redeemed')">
                <TimeUtc v-if="row.redeemed_at" :value="row.redeemed_at" />
                <!-- In words, not a dash: a code that was never exchanged is a fact worth reading. -->
                <span v-else class="muted" data-redeemed="no">{{ t('delegations.notRedeemed') }}</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <ListEmpty v-else-if="data.total === 0" :list="list" :empty="t('delegations.empty')" :hint="t('delegations.emptyHint')" />
      <ListPagination :list="list" :total="data.total" :page="data.page" :limit="data.limit" :shown="data.items.length" />
      <p class="muted">{{ t('common.timesUtc') }}</p>
    </template>
  </div>
</template>
