<script setup lang="ts">
// One incident with the history of its states: GET /api/manager/incidents/<device>/<incident>. First what was found, with
// the lines around it, as the window shows it; then where it got, where it happened and the decision; then the technical
// record. The server holds the mark in the place of the secret, never the secret.
import type { IncidentDetail } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const route = useRoute()
const device = computed(() => param(route.params.device))
const id = computed(() => param(route.params.id))
const { data, state, reload } = useApi<IncidentDetail>(() => ({ path: `/api/manager/incidents/${segment(device.value)}/${segment(id.value)}` }))
const incident = computed(() => data.value?.incident ?? null)
const tool = computed(() => incident.value?.agent_tool ?? incident.value?.origin?.tool ?? null)
const unchecked = computed(() => (incident.value && isUnchecked(incident.value) ? uncheckedTexts(incident.value.rule) : null))
const refused = computed(() => incident.value?.state === 'rejected')
const places = ['model', 'host', 'disk'] as const
const title = computed(() => (incident.value ? t('incidents.one', { what: incidentWords(incident.value, t, label), when: utcTime(incident.value.detected_at ?? incident.value.received_at, false) }) : t('incidents.incident')))
const crumbs = computed(() => [{ to: '/incidents', label: t('incidents.title') }])
</script>

<template>
  <div class="page page-narrow">
    <PageHead :title="title" :crumbs="crumbs">
      <template v-if="incident" #state><StateBadge group="incidentState" :value="incident.state" /></template>
    </PageHead>

    <ViewState v-if="state !== 'ready'" :state="state" :back="{ to: '/incidents', label: t('incidents.backToList') }" @retry="reload" />
    <template v-else-if="incident && data">
      <div v-if="refused" class="notice notice-warning">
        <AppIcon name="ban" />
        <p class="notice-title">{{ t('incidents.refusedTitle') }}</p>
        <p>{{ t('incidents.refusedText') }} <code v-if="incident.rejected_rule">{{ incident.rejected_rule }}</code></p>
      </div>
      <div v-else-if="unchecked" class="notice notice-info">
        <AppIcon name="info" />
        <p class="notice-title">{{ t(unchecked.title) }}</p>
        <p>{{ t(unchecked.text) }}</p>
        <p>{{ t('incidents.uncheckedNext') }}</p>
      </div>

      <section v-if="!refused" class="panel" aria-labelledby="incident-found">
        <h2 id="incident-found"><template v-if="unchecked">{{ t('incidents.uncheckedFound') }}</template><template v-else-if="incident.secret_type">{{ t('incidents.foundKind', { kind: label('secretType', incident.secret_type) }) }}</template><template v-else>{{ t('incidents.foundTitle') }}</template></h2>
        <IncidentExcerpt :incident="incident" />
      </section>

      <div v-if="!refused" class="columns">
        <section class="panel facts" aria-labelledby="incident-reached">
          <h2 id="incident-reached">{{ unchecked ? t('incidents.uncheckedReached') : t('incidents.reachedTitle') }}</h2>
          <dl>
            <template v-for="place in places" :key="place">
              <dt>{{ t(`incidents.reachedPlace.${place}`) }}</dt>
              <dd><StateBadge group="reach" :value="incident.reached?.[place] ?? 'unknown'" /></dd>
            </template>
          </dl>
          <!-- As the window says it: the value reached the model because a person allowed the blocked message. -->
          <p v-if="incident.sent_with_consent" data-consent>
            <i18n-t :keypath="'incidents.consent'" scope="global"><template #by><bdi><PlainText :text="incident.sent_with_consent.by" /></bdi></template><template #at><TimeUtc :value="incident.sent_with_consent.at" zone /></template></i18n-t>
          </p>
        </section>

        <section class="panel facts" aria-labelledby="incident-where">
          <h2 id="incident-where">{{ t('incidents.where') }}</h2>
          <dl>
            <dt>{{ t('incidents.user') }}</dt>
            <dd><bdi v-if="incident.user"><PlainText :text="incident.user" /></bdi><NoValue v-else /></dd>
            <dt>{{ t('incidents.system') }}</dt>
            <dd><SystemRef :id="incident.system" :name="incident.system_name" :hidden="incident.system_name_hidden" :namesake="incident.system_namesake" :workspace="incident.system_workspace" /></dd>
            <dt>{{ isTarget({ kind: incident.host_kind }) ? t(`knowledge.kind.${incident.host_kind}`) : t('incidents.host') }}</dt>
            <dd><HostRef :id="incident.host" :name="incident.host_name" :kind="incident.host_kind" /></dd>
            <dt>{{ t('incidents.session') }}</dt>
            <dd><code v-if="incident.session" dir="ltr"><PlainText :text="incident.session" /></code><NoValue v-else /></dd>
            <dt>{{ t('incidents.conversation') }}</dt>
            <dd>
              <template v-if="incident.conversation">
                <code dir="ltr"><PlainText :text="incident.conversation" /></code>
                <NuxtLink class="cell-sub" :to="{ path: '/audit', query: { conversation: incident.conversation, device } }">{{ t('incidents.auditOfConversation') }}</NuxtLink>
              </template>
              <NoValue v-else />
            </dd>
          </dl>
        </section>

        <section class="panel facts" aria-labelledby="incident-decision">
          <h2 id="incident-decision">{{ t('incidents.decision') }}</h2>
          <dl>
            <dt>{{ t('incidents.state') }}</dt>
            <dd><StateBadge group="incidentState" :value="incident.state" /></dd>
            <dt>{{ t('incidents.decidedBy') }}</dt>
            <dd><bdi v-if="incident.decided_by"><PlainText :text="incident.decided_by" /></bdi><NoValue v-else :text="t('incidents.notDecided')" /></dd>
            <dt>{{ t('incidents.decidedAt') }}</dt>
            <dd><TimeUtc :value="incident.decided_at" zone /></dd>
          </dl>
          <p v-if="incident.state === 'open'" class="muted">{{ t('incidents.openHint') }}</p>
        </section>

        <section class="panel facts" aria-labelledby="incident-what">
          <h2 id="incident-what">{{ t('incidents.what') }}</h2>
          <dl>
            <dt>{{ t('incidents.rule') }}</dt>
            <dd><IncidentRule :rule="incident.rule" :secret-type="incident.secret_type" /></dd>
            <dt>{{ t('incidents.secretType') }}</dt>
            <dd><template v-if="incident.secret_type">{{ label('secretType', incident.secret_type) }}</template><NoValue v-else /></dd>
            <template v-if="formatHint(incident.format)">
              <dt>{{ t('incidents.formatTitle') }}</dt>
              <dd><IncidentFormat :format="incident.format" note /></dd>
            </template>
            <dt>{{ t('incidents.route') }}</dt>
            <dd><template v-if="incident.route">{{ label('route', incident.route) }}</template><NoValue v-else /></dd>
            <dt>{{ t('incidents.tool') }}</dt>
            <dd><code v-if="tool" dir="ltr"><PlainText :text="tool" /></code><NoValue v-else /></dd>
            <dt>{{ t('incidents.occurrences') }}</dt>
            <dd><template v-if="incident.occurrences !== null">{{ n(incident.occurrences) }}</template><NoValue v-else /></dd>
            <dt>{{ t('incidents.detectedLong') }}</dt>
            <dd><TimeUtc :value="incident.detected_at" zone /></dd>
            <dt>{{ t('common.received') }}</dt>
            <dd><TimeUtc :value="incident.received_at" zone /></dd>
          </dl>
        </section>
      </div>

      <section class="panel facts" aria-labelledby="incident-upload">
        <h2 id="incident-upload">{{ t('common.upload') }}</h2>
        <dl>
          <dt>{{ t('incidents.incidentId') }}</dt>
          <dd><CopyValue :value="id" :what="t('incidents.incidentId')" /></dd>
          <dt>{{ t('common.device') }}</dt>
          <dd><NamedRef :value="incident.device" :what="t('common.deviceId')" /></dd>
          <dt>{{ t('common.deviceId') }}</dt>
          <!-- The identifier is the device's OAuth client id (`partnerit_dev_…`), which looks like a token: the note says
               what it is (job-22h). -->
          <dd><CopyValue :value="device" :what="t('common.deviceId')" /><span class="cell-sub">{{ t('common.deviceIdHint') }}</span></dd>
          <dt>{{ t('common.uploadedBy') }}</dt>
          <dd><NamedRef :value="incident.uploaded_by" :what="t('common.userId')" /></dd>
          <template v-if="refused">
            <dt>{{ t('common.received') }}</dt>
            <dd><TimeUtc :value="incident.received_at" zone /></dd>
          </template>
        </dl>
      </section>

      <section class="section" aria-labelledby="incident-history">
        <div class="section-head">
          <h2 id="incident-history">{{ t('incidents.history') }}</h2>
          <span class="count">{{ t('incidents.historyHint') }}</span>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col" class="num">{{ t('common.itemNumber') }}</th>
                <th scope="col">{{ t('incidents.event') }}</th>
                <th scope="col">{{ t('incidents.state') }}</th>
                <th scope="col">{{ t('incidents.decidedBy') }}</th>
                <th scope="col">{{ t('incidents.decidedAt') }}</th>
                <th scope="col">{{ t('common.received') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="entry in data.history" :key="entry.number">
                <th scope="row" class="num" :data-label="t('common.itemNumber')">{{ entry.number }}</th>
                <td :data-label="t('incidents.event')">{{ label('incidentEvent', entry.kind) }}</td>
                <td :data-label="t('incidents.state')">
                  <StateBadge v-if="entry.rejected_rule" group="incidentState" value="rejected" />
                  <StateBadge v-else-if="entry.state" group="incidentState" :value="entry.state" />
                  <NoValue v-else />
                  <span v-if="entry.rejected_rule" class="cell-sub">{{ t('incidents.refusedBy') }} <code>{{ entry.rejected_rule }}</code></span>
                </td>
                <td :data-label="t('incidents.decidedBy')"><bdi v-if="entry.by"><PlainText :text="entry.by" /></bdi><NoValue v-else /></td>
                <td :data-label="t('incidents.decidedAt')"><TimeUtc :value="entry.at" /></td>
                <td :data-label="t('common.received')"><TimeUtc :value="entry.received_at" /></td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="muted">{{ t('common.timesUtc') }}</p>
      </section>
    </template>
  </div>
</template>
