<script setup lang="ts">
// What the intake noticed while the stations uploaded (GET /api/sync/flags): a repeat that differs from the stored item,
// a break in an audit chain, and a payload refused because it held something shaped like a secret. Administrators and
// managers read every flag; an operator reads the flags raised by their own uploads, from the same address. The server
// filters, sorts and pages the list.
import type { Flag, Page } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const session = useSession()
const devices = useDevices()
const list = useListQuery({ filters: ['kind', 'device'], sorts: ['created_at'], defaultSort: 'created_at', defaultOrder: 'desc', descendingFirst: ['created_at'] })
const { data, state, detail, busy, reload } = useApi<Page<Flag>>(() => ({ path: '/api/sync/flags', query: list.apiQuery.value }), {
  announce: (answer) => (answer.total ? t('flags.found', { count: n(answer.total) }) : t('flags.empty')),
})

const kinds = computed(() => FLAG_KINDS.map((value) => ({ value, label: label('flagKind', value) })))
/** Whose uploads the list holds: everybody's for an administrator or a manager, the visitor's own otherwise. */
const everybody = computed(() => !session.me.value || session.hasRole('admin', 'manager'))
const text = (value: unknown): string | null => (typeof value === 'string' && value ? value : null)
/** The record a flag is about, where a page shows it: an audit record by its number; the refused incidents of the device. */
function target(flag: Flag) {
  if (!flag.device) return null
  if (flag.stream === 'audit' && flag.number !== null) return { to: `/audit/${segment(flag.device.id)}/${flag.number}`, label: t('flags.openRecord') }
  if (flag.stream === 'incidents' && flag.kind === 'secret_suspected') return { to: { path: '/incidents', query: { device: flag.device.id, state: 'rejected' } }, label: t('flags.openRefused') }
  return null
}
</script>

<template>
  <div class="page">
    <PageHead :title="t('flags.title')" :lead="everybody ? t('flags.lead') : t('flags.leadOwn')" />

    <!-- A role the server refuses (a signed-in account without a role) has nothing to filter. -->
    <FilterForm v-if="state !== 'refused'" :list="list" :label="t('flags.filters')">
      <template #default="{ form }">
        <FieldSelect v-model="form.kind" name="kind" :label="t('flags.kind')" :options="kinds" />
        <FieldSelect v-model="form.device" name="device" :label="t('common.device')" :options="devices" :span="2" />
      </template>
    </FilterForm>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :cleared="list.cleared.value" @retry="reload" />
    <template v-else-if="data">
      <div v-if="data.items.length" class="table-wrap">
        <table class="data-table wide" :aria-busy="busy">
          <caption>{{ t('flags.caption', { count: n(data.total) }) }}</caption>
          <thead>
            <tr>
              <SortHeader :list="list" column="created_at" :label="t('flags.raised')" />
              <th scope="col">{{ t('flags.kind') }}</th>
              <th scope="col">{{ t('flags.stream') }}</th>
              <th scope="col" class="num">{{ t('flags.number') }}</th>
              <th scope="col">{{ t('common.device') }}</th>
              <th scope="col">{{ t('flags.detail') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="flag in data.items" :key="flag.id" :data-flag="flag.kind">
              <td :data-label="t('flags.raised')"><TimeUtc :value="flag.created_at" /></td>
              <th scope="row" :data-label="t('flags.kind')"><StateBadge group="flagKind" :value="flag.kind" /></th>
              <td :data-label="t('flags.stream')"><template v-if="flag.stream">{{ label('stream', flag.stream) }}</template><NoValue v-else /></td>
              <td class="num" :data-label="t('flags.number')"><template v-if="flag.number !== null">{{ flag.number }}</template><NoValue v-else /></td>
              <td :data-label="t('common.device')">
                <NamedRef :value="flag.device" :what="t('common.deviceId')" />
                <!-- Whose upload raised it: worth saying only where the list holds everybody's. -->
                <span v-if="everybody && flag.user" class="cell-sub">{{ flag.user.name ?? t('devices.deletedUser') }}</span>
              </td>
              <td :data-label="t('flags.detail')">
                <div class="collision">
                  <template v-if="flag.kind === 'conflict'">
                    <p>{{ t('flags.conflictText') }}</p>
                    <dl class="hash-pairs">
                      <template v-if="text(flag.detail?.stored_sha256)">
                        <dt>{{ t('flags.storedHash') }}</dt>
                        <dd><CopyValue :value="text(flag.detail?.stored_sha256)!" :what="t('flags.storedHash')" short width="14rem" /></dd>
                      </template>
                      <template v-if="text(flag.detail?.offered_sha256)">
                        <dt>{{ t('flags.offeredHash') }}</dt>
                        <dd><CopyValue :value="text(flag.detail?.offered_sha256)!" :what="t('flags.offeredHash')" short width="14rem" /></dd>
                      </template>
                    </dl>
                  </template>
                  <template v-else-if="flag.kind === 'chain_break'">
                    <p>{{ t('flags.chainText', { reason: label('chainBreak', text(flag.detail?.reason)) || t('common.none') }) }}</p>
                    <dl class="hash-pairs">
                      <template v-if="text(flag.detail?.expected_prev)">
                        <dt>{{ t('flags.expectedPrev') }}</dt>
                        <dd><CopyValue :value="text(flag.detail?.expected_prev)!" :what="t('flags.expectedPrev')" short width="14rem" /></dd>
                      </template>
                      <template v-if="text(flag.detail?.got_prev)">
                        <dt>{{ t('flags.gotPrev') }}</dt>
                        <dd><CopyValue :value="text(flag.detail?.got_prev)!" :what="t('flags.gotPrev')" short width="14rem" /></dd>
                      </template>
                    </dl>
                  </template>
                  <template v-else-if="flag.kind === 'secret_suspected'">
                    <p>{{ t('flags.secretText') }}</p>
                    <p v-if="text(flag.detail?.rule)" class="muted">{{ t('flags.rule') }} <code>{{ text(flag.detail?.rule) }}</code></p>
                  </template>
                  <JsonBlock v-else-if="flag.detail" :value="flag.detail" :label="t('flags.detail')" />
                  <NuxtLink v-if="target(flag)" :to="target(flag)!.to">{{ target(flag)!.label }}</NuxtLink>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <ListEmpty v-else-if="data.total === 0" :list="list" :empty="t('flags.empty')" :hint="everybody ? t('flags.emptyHint') : t('flags.emptyHintOwn')" />
      <ListPagination :list="list" :total="data.total" :page="data.page" :limit="data.limit" :shown="data.items.length" />
      <p v-if="data.total" class="muted">{{ t('common.timesUtc') }}</p>
    </template>
  </div>
</template>
