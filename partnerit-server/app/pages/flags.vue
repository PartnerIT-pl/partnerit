<script setup lang="ts">
// What the intake noticed while the stations uploaded (GET /api/sync/flags; administrator and manager): a repeat that
// differs from the stored item, a break in an audit chain, and a payload refused because it held something shaped like
// a secret. The endpoint pages and counts them; this view still asks for one page of up to a chosen limit and has no pages.
import type { Flag, Page } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const devices = useDevices()
const DEFAULT_LIMIT = 100
const list = useListQuery({ filters: ['kind', 'device', 'limit'], sorts: [], defaultSort: '', defaultOrder: 'desc' })
const { data, state, detail, busy, reload } = useApi<Page<Flag>>(() => ({ path: '/api/sync/flags', query: list.filterQuery.value }), {
  announce: (answer) => (answer.items.length ? t('flags.found', { count: n(answer.items.length) }) : t('flags.empty')),
})

const kinds = computed(() => FLAG_KINDS.map((value) => ({ value, label: label('flagKind', value) })))
const limits = ['200', '500'].map((value) => ({ value, label: value }))
const limit = computed(() => Number(list.values.value.limit) || DEFAULT_LIMIT)
const deviceName = (id: string | null) => (id ? (devices.value.find((device) => device.value === id)?.label ?? null) : null)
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
    <PageHead :title="t('flags.title')" :lead="t('flags.lead')" />

    <!-- A role the server refuses has nothing to filter. -->
    <FilterForm v-if="state !== 'refused'" :list="list" :label="t('flags.filters')">
      <template #default="{ form }">
        <FieldSelect v-model="form.kind" name="kind" :label="t('flags.kind')" :options="kinds" />
        <FieldSelect v-model="form.device" name="device" :label="t('common.device')" :options="devices" :span="2" />
        <FieldSelect v-model="form.limit" name="limit" :label="t('flags.limit')" :options="limits" :any="String(DEFAULT_LIMIT)" />
      </template>
    </FilterForm>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :cleared="list.cleared.value" @retry="reload" />
    <template v-else-if="data">
      <div v-if="data.items.length" class="table-wrap">
        <table class="data-table wide" :aria-busy="busy">
          <caption>{{ t('flags.caption', { count: n(data.items.length) }) }}</caption>
          <thead>
            <tr>
              <th scope="col">{{ t('flags.raised') }}</th>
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
                <template v-if="deviceName(flag.device?.id ?? null)">{{ deviceName(flag.device?.id ?? null) }}</template>
                <CopyValue v-else-if="flag.device" :value="flag.device.id" :what="t('common.deviceId')" short width="12rem" />
                <NoValue v-else />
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
      <ListEmpty v-else :list="list" :empty="t('flags.empty')" :hint="t('flags.emptyHint')" />
      <p v-if="data.items.length >= limit" class="notice notice-info"><AppIcon name="info" /><span>{{ t('flags.limitHint', { limit: n(limit) }) }}</span></p>
      <p v-if="data.items.length" class="muted">{{ t('common.timesUtc') }}</p>
    </template>
  </div>
</template>
