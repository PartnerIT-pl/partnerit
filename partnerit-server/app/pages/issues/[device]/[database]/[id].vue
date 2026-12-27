<script setup lang="ts">
// One issue with its events (GET /api/manager/issues/<device>/<database>/<issue>). The events are paged by their
// number in the upload stream; an issue that arrived in a full export has no events.
import type { IssueDetail } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const route = useRoute()
const device = computed(() => param(route.params.device))
const database = computed(() => param(route.params.database))
const id = computed(() => param(route.params.id))
// The events sort by their number only; the column header turns the order round.
const list = useListQuery({ filters: [], sorts: ['number'], defaultSort: 'number', defaultOrder: 'asc' })
const { data, state, detail, busy, reload } = useApi<IssueDetail>(() => ({
  path: `/api/manager/issues/${segment(device.value)}/${segment(database.value)}/${segment(id.value)}`,
  query: { page: list.page.value, limit: list.limit.value, order: list.order.value },
}))
const issue = computed(() => data.value?.issue ?? null)
/** Where a deleted issue went with its host: its page there has the same device, whose upload both are. */
const movedTo = computed(() => (issue.value?.deleted ? (data.value?.moved_to ?? null) : null))
const crumbs = computed(() => [{ to: '/issues', label: t('issues.title') }])
</script>

<template>
  <div class="page page-narrow">
    <PageHead :title="issue?.title ?? t('issues.one', { id })" :tab="t('issues.one', { id })" :crumbs="crumbs">
      <template v-if="issue" #state>
        <span v-if="issue.deleted" class="badge"><AppIcon name="x-circle" /><span>{{ t('issues.deleted') }}</span></span>
        <StateBadge v-else-if="issue.status" group="issueStatus" :value="issue.status" />
      </template>
    </PageHead>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :back="{ to: '/issues', label: t('issues.backToList') }" @retry="reload" />
    <template v-else-if="issue && data">
      <div v-if="movedTo" class="notice notice-info" data-moved>
        <AppIcon name="info" />
        <p class="notice-title">{{ t('issues.moved') }}</p>
        <p>{{ t('issues.movedText', { id: movedTo.issue_id }) }} <SystemRef :id="movedTo.system_id" :name="movedTo.system_name" :namesake="movedTo.system_namesake" :workspace="movedTo.system_workspace" :with-id="false" /></p>
        <p v-if="movedTo.available"><NuxtLink :to="`/issues/${segment(device)}/${segment(movedTo.database_id)}/${segment(movedTo.issue_id)}`">{{ t('issues.movedOpen', { id: movedTo.issue_id }) }}</NuxtLink></p>
        <p v-else>{{ t('issues.movedMissing') }}</p>
      </div>
      <div v-if="issue.title === null" class="notice notice-warning">
        <AppIcon name="eye-off" />
        <p class="notice-title">{{ t('issues.withheld') }}</p>
        <p>{{ t('issues.withheldText') }}</p>
      </div>

      <div class="columns">
        <section class="panel facts" aria-labelledby="issue-about">
          <h2 id="issue-about">{{ t('issues.about') }}</h2>
          <dl>
            <dt>{{ t('common.identifier') }}</dt>
            <dd><CopyValue :value="issue.issue_id" :what="t('common.identifier')" /></dd>
            <dt>{{ t('issues.status') }}</dt>
            <dd>
              <StateBadge v-if="issue.status" group="issueStatus" :value="issue.status" plain /><NoValue v-else />
              <span v-if="issue.deleted" class="muted"> · {{ t('issues.deleted') }}</span>
            </dd>
            <dt>{{ t('issues.priority') }}</dt>
            <dd><template v-if="issue.priority !== null">P{{ issue.priority }}</template><NoValue v-else /></dd>
            <dt>{{ t('issues.type') }}</dt>
            <dd><template v-if="issue.type">{{ issue.type }}</template><NoValue v-else /></dd>
            <dt>{{ t('issues.assignee') }}</dt>
            <dd><template v-if="issue.assignee">{{ issue.assignee }}</template><NoValue v-else /></dd>
            <dt>{{ t('issues.labels') }}</dt>
            <dd>
              <span v-if="issue.labels.length" class="tags"><span v-for="tag in issue.labels" :key="tag" class="tag">{{ tag }}</span></span>
              <NoValue v-else />
            </dd>
            <dt>{{ t('issues.createdBy') }}</dt>
            <dd><template v-if="issue.created_by">{{ issue.created_by }}</template><NoValue v-else /></dd>
            <dt>{{ t('issues.created') }}</dt>
            <dd><TimeUtc :value="issue.created_at" zone /></dd>
            <dt>{{ t('issues.updated') }}</dt>
            <dd><TimeUtc :value="issue.updated_at" zone /></dd>
            <dt>{{ t('issues.closed') }}</dt>
            <dd><TimeUtc :value="issue.closed_at" zone /></dd>
          </dl>
        </section>

        <section class="panel facts" aria-labelledby="issue-where">
          <h2 id="issue-where">{{ t('issues.where') }}</h2>
          <dl>
            <dt>{{ t('issues.database') }}</dt>
            <dd>
              <DatabaseRef :id="issue.database_id" :system-id="issue.system_id" :system-name="issue.system_name" :system-hidden="issue.system_name_hidden" :system-namesake="issue.system_namesake" :system-workspace="issue.system_workspace" :with-id="false" />
              <NuxtLink class="cell-sub" :to="{ path: '/issues', query: { database: issue.database_id } }">{{ t('issues.sameDatabase') }}</NuxtLink>
            </dd>
            <dt>{{ t('issues.databaseId') }}</dt>
            <dd><CopyValue :value="issue.database_id" :what="t('issues.databaseId')" /></dd>
            <dt>{{ t('issues.prefix') }}</dt>
            <dd><code v-if="issue.prefix">{{ issue.prefix }}</code><NoValue v-else /></dd>
            <template v-if="data.database">
              <dt>{{ t('issues.journal') }}</dt>
              <dd><template v-if="data.database.journal_position !== null">{{ n(data.database.journal_position) }}</template><NoValue v-else /></dd>
              <dt>{{ t('issues.lastExport') }}</dt>
              <dd><code v-if="data.database.last_export_id">{{ data.database.last_export_id }}</code><NoValue v-else /></dd>
            </template>
            <dt>{{ t('common.device') }}</dt>
            <dd><NamedRef :value="issue.device" :what="t('common.deviceId')" /></dd>
            <dt>{{ t('common.uploadedBy') }}</dt>
            <dd><NamedRef :value="issue.uploaded_by" :what="t('common.userId')" /></dd>
          </dl>
        </section>
      </div>

      <section class="section" aria-labelledby="issue-events">
        <div class="section-head">
          <h2 id="issue-events">{{ t('issues.events') }}</h2>
          <span class="count">{{ t('issues.eventsCount', { count: n(data.events.total) }) }}</span>
        </div>
        <p v-if="data.events.total === 0" class="muted">{{ t('issues.eventsEmpty') }}</p>
        <template v-else>
          <div class="table-wrap">
            <table class="data-table" :aria-busy="busy">
              <thead>
                <tr>
                  <SortHeader :list="list" column="number" :label="t('common.itemNumber')" numeric />
                  <th scope="col">{{ t('issues.time') }}</th>
                  <th scope="col">{{ t('issues.op') }}</th>
                  <th scope="col">{{ t('issues.actor') }}</th>
                  <th scope="col">{{ t('issues.recordOf') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="event in data.events.items" :key="event.number">
                  <th scope="row" class="num" :data-label="t('common.itemNumber')">{{ event.number }}</th>
                  <td :data-label="t('issues.time')"><TimeUtc :value="event.ts ?? event.received_at" /></td>
                  <td :data-label="t('issues.op')"><template v-if="event.op">{{ label('issueOp', event.op) }}</template><NoValue v-else /></td>
                  <td :data-label="t('issues.actor')"><template v-if="event.actor">{{ event.actor }}</template><NoValue v-else /></td>
                  <td :data-label="t('issues.recordOf')">
                    <ContentMark v-if="event.withheld || event.rejected_rule" :withheld="event.withheld" :rejected-rule="event.rejected_rule" />
                    <details v-else-if="event.record !== null && event.record !== undefined" class="disclosure">
                      <summary>{{ t('issues.showRecord') }}</summary>
                      <JsonBlock :value="event.record" :label="t('issues.recordOf')" />
                    </details>
                    <NoValue v-else />
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <ListPagination :list="list" :total="data.events.total" :page="data.events.page" :limit="data.events.limit" :shown="data.events.items.length" />
        </template>
        <p class="muted">{{ t('common.timesUtc') }}</p>
      </section>
    </template>
  </div>
</template>
