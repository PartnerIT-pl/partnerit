<script setup lang="ts">
// The Kubernetes clusters and the cloud accounts the cores know (GET /api/manager/knowledge/records): what each is, which systems
// have which part of it, whether it counts as production, and when and by whom it was last seen. A cluster belongs to several
// systems as a rule, so the records have a list of their own beside the systems. Systems the reader may not read are counted.
import type { Page, RecordRow } from '~/utils/api-types'

const { t, n } = useI18n()
const { systemWords, systemOptions } = useDirectory()
const { everybody } = useSession()
/** An operator's list holds a part of what was uploaded, so an empty one says nothing about the others. */
const empty = computed(() => (everybody.value ? t('knowledge.records.empty') : t('knowledge.records.emptyOwn')))
const list = useListQuery({ filters: ['q', 'kind', 'provider', 'system'], sorts: ['last_seen_at', 'first_seen_at', 'name'], defaultSort: 'last_seen_at', defaultOrder: 'desc', descendingFirst: ['last_seen_at', 'first_seen_at'] })
const { data, state, detail, busy, reload } = useApi<Page<RecordRow>>(() => ({ path: '/api/manager/knowledge/records', query: list.apiQuery.value }), {
  announce: (page) => (page.total ? t('knowledge.records.found', { count: n(page.total) }) : empty.value),
})
const section = computed(() => ({ label: t('nav.knowledge'), views: KNOWLEDGE_VIEWS.map((view) => ({ to: view.to, label: t(view.label) })) }))
const kinds = computed(() => RECORD_KINDS.map((value) => ({ value, label: t(`knowledge.kind.${value}`) })))
const providers = computed(() => PROVIDERS.map((value) => ({ value, label: t(`knowledge.provider.${value}`) })))
</script>

<template>
  <div class="page">
    <PageHead :title="t('knowledge.records.title')" :section="section" :lead="t('knowledge.records.lead')" />

    <FilterForm :list="list" :label="t('knowledge.records.filters')">
      <template #default="{ form }">
        <FieldText v-model="form.q" name="q" type="search" :label="t('knowledge.records.search')" />
        <FieldSelect v-model="form.kind" name="kind" :label="t('knowledge.records.kind')" :options="kinds" />
        <FieldSelect v-model="form.provider" name="provider" :label="t('knowledge.records.provider')" :options="providers" />
        <FieldSelect v-model="form.system" name="system" :label="t('common.system')" :options="systemOptions" />
      </template>
    </FilterForm>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :cleared="list.cleared.value" @retry="reload" />
    <template v-else-if="data">
      <div v-if="data.items.length" class="table-wrap">
        <table class="data-table" :aria-busy="busy">
          <caption>{{ t('knowledge.records.caption', { count: n(data.total) }) }}</caption>
          <thead>
            <tr>
              <SortHeader :list="list" column="name" :label="t('common.name')" />
              <th scope="col">{{ t('knowledge.records.systems') }}</th>
              <th scope="col">{{ t('knowledge.records.productionColumn') }}</th>
              <SortHeader :list="list" column="last_seen_at" :label="t('knowledge.lastSeen')" />
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in data.items" :key="row.host_id" :data-record="row.host_id">
              <th scope="row" :data-label="t('common.name')">
                <RecordRef :id="row.host_id" :kind="row.kind" :name="row.label" :provider="row.provider" words>
                  <span v-if="row.about.account" class="cell-sub">{{ t('knowledge.records.accountNumber') }} <code>{{ row.about.account }}</code></span>
                  <span v-if="row.addresses.length" class="cell-sub"><code>{{ row.addresses[0] }}</code></span>
                  <StateBadge v-if="row.identity !== 'confirmed'" group="recordIdentity" :value="row.identity" />
                </RecordRef>
              </th>
              <td :data-label="t('knowledge.records.systems')">
                <ul v-if="row.placements.length" class="plain-list record-placements">
                  <li v-for="place in row.placements" :key="place.system_id">
                    <NuxtLink :to="systemPage(place.system_id)">{{ systemWords(place.system_id, place.name, place) ?? t('knowledge.otherSystem') }}</NuxtLink>
                    <span class="cell-sub"><RecordPart :scope="place.scope" :kind="row.kind" /></span>
                  </li>
                </ul>
                <span v-else-if="!row.hidden_placements" class="muted">{{ t('knowledge.records.noSystem') }}</span>
                <span v-if="row.hidden_placements" class="cell-sub" data-hidden>{{ t('knowledge.records.hiddenSystems', { n: n(row.hidden_placements) }) }}</span>
              </td>
              <td :data-label="t('knowledge.records.productionColumn')">
                <span class="cell-lines">
                  <RecordProduction :record="row.production.record" :placement="row.placements.some((place) => place.mark === 'confirmed') ? 'confirmed' : row.placements.some((place) => place.mark === 'suggested') ? 'suggested' : null" />
                  <span v-if="!row.production.confirmed && row.placements.some((place) => place.production)" class="cell-sub">
                    {{ t('knowledge.records.onlyIn', { systems: row.placements.filter((place) => place.production).map((place) => systemWords(place.system_id, place.name, place) ?? t('knowledge.otherSystem')).join(', ') }) }}
                  </span>
                </span>
              </td>
              <td :data-label="t('knowledge.lastSeen')">
                <TimeUtc :value="row.last_seen_at" minutes />
                <span v-if="row.last_seen_by.user" class="cell-sub"><NamedRef :value="row.last_seen_by.user" :what="t('common.userId')" /></span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <ListEmpty v-else-if="data.total === 0" :list="list" :empty="empty" :scope="everybody ? undefined : t('knowledge.records.scopeOwn')" :hint="t('knowledge.records.emptyHint')" />
      <ListPagination :list="list" :total="data.total" :page="data.page" :limit="data.limit" :shown="data.items.length" />
      <p class="muted">{{ t('common.timesUtc') }}</p>
    </template>
  </div>
</template>
