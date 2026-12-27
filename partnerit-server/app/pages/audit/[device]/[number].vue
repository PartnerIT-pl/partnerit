<script setup lang="ts">
// One audit record by its number in the device's stream (GET /api/manager/audit/<device>/<number>): what it says, its
// place in the hash chain, and the break of the chain when this record caused one.
import type { AuditDetail, AuditRow, Page } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const { targetKind } = useDirectory()
const route = useRoute()
const device = computed(() => param(route.params.device))
const number = computed(() => param(route.params.number))
const { data, state, detail, reload } = useApi<AuditDetail>(() => ({ path: `/api/manager/audit/${segment(device.value)}/${segment(number.value)}` }))
// How many records the device has uploaded, to know whether a next one exists.
const { data: stream } = useApi<Page<AuditRow>>(() => ({ path: '/api/manager/audit', query: { device: device.value, limit: 1 } }))

const record = computed(() => data.value?.record ?? null)
const deviceName = computed(() => record.value?.device?.name ?? device.value)
const crumbs = computed(() => [
  { to: '/audit', label: t('audit.title') },
  { to: { path: '/audit', query: { device: device.value } }, label: deviceName.value },
])
const previous = computed(() => (record.value && record.value.number > 1 ? record.value.number - 1 : null))
const next = computed(() => (record.value && stream.value && record.value.number < stream.value.total ? record.value.number + 1 : null))
const to = (target: number) => `/audit/${segment(device.value)}/${target}`
const prevHash = computed(() => (typeof data.value?.payload?.prev === 'string' ? data.value.payload.prev : null))
</script>

<template>
  <div class="page page-narrow">
    <PageHead :title="t('audit.one', { number, device: deviceName })" :tab="t('audit.oneTab', { number })" :crumbs="crumbs">
      <template v-if="record" #actions>
        <NuxtLink v-if="previous" class="button" rel="prev" :to="to(previous)"><AppIcon name="chevron-left" />{{ t('audit.previousRecord') }}</NuxtLink>
        <NuxtLink v-if="next" class="button" rel="next" :to="to(next)">{{ t('audit.nextRecord') }}<AppIcon name="chevron-right" /></NuxtLink>
      </template>
    </PageHead>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :back="{ to: '/audit', label: t('audit.backToList') }" @retry="reload" />
    <template v-else-if="record && data">
      <div v-if="data.chain_break" class="notice notice-danger" data-chain-break>
        <AppIcon name="link-break" />
        <p class="notice-title">{{ t('audit.chainBroken') }}</p>
        <p>{{ t('audit.chainBrokenText') }} {{ label('chainBreak', data.chain_break.reason) }}.</p>
        <p><NuxtLink to="/audit/chains">{{ t('audit.chainsTitle') }}</NuxtLink></p>
      </div>
      <div v-if="record.rejected_rule" class="notice notice-warning">
        <AppIcon name="shield" />
        <p class="notice-title">{{ t('audit.refusedTitle') }}</p>
        <p>{{ t('audit.refusedText') }} <code>{{ record.rejected_rule }}</code></p>
      </div>
      <div v-else-if="record.withheld" class="notice notice-warning">
        <AppIcon name="eye-off" />
        <p class="notice-title">{{ record.withheld === 'secret' ? t('common.withheldSecret') : t('common.withheldOversized') }}</p>
        <p>{{ t('audit.withheldText') }}</p>
      </div>

      <div class="columns">
        <section class="panel facts" aria-labelledby="record-what">
          <h2 id="record-what">{{ t('audit.record') }}</h2>
          <dl>
            <dt>{{ t('audit.kind') }}</dt>
            <dd>
              <template v-if="record.kind"><PlainText :text="label('auditKind', record.kind)" /> <code v-if="label('auditKind', record.kind) !== record.kind" class="cell-sub"><PlainText :text="record.kind" /></code></template>
              <NoValue v-else />
            </dd>
            <dt>{{ t('audit.outcome') }}</dt>
            <dd><StateBadge v-if="record.outcome" group="outcome" :value="record.outcome" /><NoValue v-else /></dd>
            <dt>{{ t('audit.tool') }}</dt>
            <dd><code v-if="record.tool" dir="ltr"><PlainText :text="record.tool" /></code><NoValue v-else /></dd>
            <dt>{{ t('audit.timeLong') }}</dt>
            <dd><TimeUtc :value="record.ts" zone /></dd>
            <dt>{{ t('common.received') }}</dt>
            <dd><TimeUtc :value="record.received_at" zone /></dd>
            <dt>{{ t('audit.sequence') }}</dt>
            <dd><template v-if="record.seq !== null">{{ n(record.seq) }}</template><NoValue v-else /></dd>
          </dl>
        </section>

        <section class="panel facts" aria-labelledby="record-where">
          <h2 id="record-where">{{ t('audit.place') }}</h2>
          <dl>
            <dt>{{ t('audit.user') }}</dt>
            <dd><bdi v-if="record.user"><PlainText :text="record.user" /></bdi><NoValue v-else /></dd>
            <dt>{{ t('common.system') }}</dt>
            <dd><SystemRef :id="record.system" :name="record.system_name" :hidden="record.system_name_hidden" :namesake="record.system_namesake" :workspace="record.system_workspace" /></dd>
            <dt>{{ targetKind(record.host) ? t(`knowledge.kind.${targetKind(record.host)}`) : t('common.host') }}</dt>
            <dd><HostRef :id="record.host" :name="record.host_name" /></dd>
            <dt>{{ t('audit.server') }}</dt>
            <dd><code v-if="record.server" dir="ltr"><PlainText :text="record.server" /></code><NoValue v-else /></dd>
            <dt>{{ t('audit.session') }}</dt>
            <dd><code v-if="record.session" dir="ltr"><PlainText :text="record.session" /></code><NoValue v-else /></dd>
            <dt>{{ t('audit.conversation') }}</dt>
            <dd>
              <template v-if="record.conversation">
                <code dir="ltr"><PlainText :text="record.conversation" /></code>
                <NuxtLink class="cell-sub" :to="{ path: '/audit', query: { conversation: record.conversation, device } }">{{ t('audit.sameConversation') }}</NuxtLink>
              </template>
              <NoValue v-else />
            </dd>
            <dt>{{ t('common.device') }}</dt>
            <dd>
              <NamedRef :value="record.device" :what="t('common.deviceId')" />
            </dd>
            <!-- The core that wrote the record, as the core put it into the record: labels it reported, not checked. -->
            <template v-if="record.core">
              <dt>{{ t('audit.core') }}</dt>
              <dd data-core>
                <template v-if="record.core.host">{{ record.core.host }}</template>
                <NoValue v-else :text="t('audit.coreNoHost')" />
                <span v-if="record.core.account" class="cell-sub">{{ t('devices.reportedAccount', { account: record.core.account }) }}</span>
                <span v-if="record.core.instance" class="cell-sub">{{ t('audit.coreInstance') }} <CopyValue :value="record.core.instance" :what="t('audit.coreInstance')" short width="12rem" /></span>
                <span class="cell-sub">{{ t('audit.coreReported') }}</span>
              </dd>
            </template>
            <dt>{{ t('common.uploadedBy') }}</dt>
            <dd><NamedRef :value="record.uploaded_by" :what="t('common.userId')" /></dd>
          </dl>
        </section>
      </div>

      <section class="panel facts" aria-labelledby="record-chain">
        <h2 id="record-chain">{{ t('audit.chain') }}</h2>
        <p v-if="data.chain_break" class="state-text tone-danger"><AppIcon name="link-break" /><span>{{ t('audit.chainNot', { reason: label('chainBreak', data.chain_break.reason) }) }}</span></p>
        <p v-else-if="!record.rejected_rule" class="state-text tone-success"><AppIcon name="link" /><span>{{ t('audit.chainOk') }}</span></p>
        <dl>
          <dt>{{ t('audit.previousHash') }}</dt>
          <dd><CopyValue v-if="prevHash" :value="prevHash" :what="t('audit.previousHash')" /><NoValue v-else /></dd>
          <dt>{{ t('audit.ownHash') }}</dt>
          <dd><CopyValue v-if="record.hash" :value="record.hash" :what="t('audit.ownHash')" /><NoValue v-else /></dd>
          <dt>{{ t('common.deviceId') }}</dt>
          <!-- The identifier is the device's OAuth client id (`partnerit_dev_…`), which looks like a token: the note says
               what it is (job-22h). -->
          <dd><CopyValue :value="device" :what="t('common.deviceId')" /><span class="cell-sub">{{ t('common.deviceIdHint') }}</span></dd>
        </dl>
      </section>

      <section class="section" aria-labelledby="record-content">
        <div class="section-head">
          <h2 id="record-content">{{ t('audit.content') }}</h2>
          <span v-if="data.payload" class="count">{{ t('audit.contentHint') }}</span>
        </div>
        <JsonBlock v-if="data.payload" :value="data.payload.data ?? data.payload" :label="t('audit.content')" />
        <p v-else class="muted">{{ t('audit.noContent') }}</p>
      </section>
    </template>
  </div>
</template>
