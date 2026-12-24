<script setup lang="ts">
// The systems the stations uploaded knowledge about (GET /api/manager/knowledge/systems). A system is shown by its
// name when a station uploaded a registry entry for it, and by its identifier otherwise.
import type { Page, SystemRow } from '~/utils/api-types'

const { t, n } = useI18n()
const { everybody } = useSession()
/** An operator's list holds a part of what was uploaded, so an empty one says nothing about the others. */
const empty = computed(() => (everybody.value ? t('knowledge.empty') : t('knowledge.emptyOwn')))
const list = useListQuery({ filters: ['q', 'workspace'], sorts: ['last_seen_at', 'first_seen_at', 'system_id'], defaultSort: 'last_seen_at', defaultOrder: 'desc', descendingFirst: ['last_seen_at', 'first_seen_at'] })
const workspaces = useWorkspaces()
const { data, state, detail, busy, reload } = useApi<Page<SystemRow>>(() => ({ path: '/api/manager/knowledge/systems', query: list.apiQuery.value }), {
  announce: (page) => (page.total ? t('knowledge.found', { count: n(page.total) }) : empty.value),
})
const section = computed(() => ({ label: t('nav.knowledge'), views: KNOWLEDGE_VIEWS.map((view) => ({ to: view.to, label: t(view.label) })) }))
</script>

<template>
  <div class="page">
    <PageHead :title="t('knowledge.title')" :section="section" />

    <FilterForm :list="list" :label="t('knowledge.filters')">
      <template #default="{ form }">
        <FieldText v-model="form.q" name="q" type="search" :label="t('knowledge.searchId')" :hint="t('knowledge.searchIdHint')" mono :span="3" />
        <FieldWorkspace v-model="form.workspace" />
      </template>
    </FilterForm>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :cleared="list.cleared.value" @retry="reload" />
    <template v-else-if="data">
      <div v-if="data.items.length" class="table-wrap">
        <table class="data-table wide" :aria-busy="busy">
          <caption>{{ t('knowledge.caption', { count: n(data.total) }) }}</caption>
          <thead>
            <tr>
              <SortHeader :list="list" column="system_id" :label="t('knowledge.system')" />
              <th scope="col">{{ t('knowledge.prefix') }}</th>
              <th v-if="workspaces.any.value" scope="col">{{ t('workspaces.one') }}</th>
              <th scope="col">{{ t('knowledge.area') }}</th>
              <th scope="col" class="num">{{ t('knowledge.hosts') }}</th>
              <th scope="col" class="num">{{ t('knowledge.records.short') }}</th>
              <th scope="col" class="num">{{ t('knowledge.facts') }}</th>
              <th scope="col" class="num">{{ t('knowledge.documents') }}</th>
              <th scope="col" class="num">{{ t('knowledge.notes') }}</th>
              <SortHeader :list="list" column="first_seen_at" :label="t('knowledge.firstSeen')" />
              <SortHeader :list="list" column="last_seen_at" :label="t('knowledge.lastSeen')" />
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in data.items" :key="row.system_id">
              <th scope="row" :data-label="t('knowledge.system')">
                <span class="cell-stack">
                  <NuxtLink :to="systemPage(row.system_id)">
                    <template v-if="row.unassigned">{{ t('knowledge.unassigned') }}</template>
                    <template v-else-if="row.name">{{ row.name }}</template>
                    <code v-else>{{ row.system_id }}</code>
                  </NuxtLink>
                  <NuxtLink v-if="row.collision" class="badge badge-warning" :to="{ path: '/knowledge/registry', query: { q: row.system_id, collisions: '1' } }">
                    <AppIcon name="conflict" /><span>{{ t('knowledge.collision') }}</span>
                  </NuxtLink>
                </span>
              </th>
              <td :data-label="t('knowledge.prefix')"><code v-if="row.prefix">{{ row.prefix }}</code><NoValue v-else /></td>
              <td v-if="workspaces.any.value" class="cell-text" :data-label="t('workspaces.one')"><template v-if="workspaces.path(row.workspace)">{{ workspaces.path(row.workspace) }}</template><NoValue v-else /></td>
              <td :data-label="t('knowledge.area')"><span v-if="row.areas?.length" class="tags" data-testid="knowledge-areas"><span v-for="a in row.areas" :key="a" class="tag">{{ a }}</span></span><NoValue v-else /></td>
              <td class="num" :data-label="t('knowledge.hosts')">{{ n(row.hosts) }}</td>
              <td class="num" :data-label="t('knowledge.records.short')">
                <NuxtLink v-if="row.records && !row.unassigned" :to="{ path: '/knowledge/records', query: { system: row.system_id } }">{{ n(row.records) }}</NuxtLink>
                <template v-else>{{ n(row.records ?? 0) }}</template>
              </td>
              <td class="num" :data-label="t('knowledge.facts')">{{ n(row.current_facts) }}</td>
              <td class="num" :data-label="t('knowledge.documents')">{{ n(row.documents) }}</td>
              <td class="num" :data-label="t('knowledge.notes')">{{ n(row.notes) }}</td>
              <td :data-label="t('knowledge.firstSeen')"><TimeUtc :value="row.first_seen_at" minutes /></td>
              <td :data-label="t('knowledge.lastSeen')"><TimeUtc :value="row.last_seen_at" minutes /></td>
            </tr>
          </tbody>
        </table>
      </div>
      <ListEmpty v-else-if="data.total === 0" :list="list" :empty="empty" :scope="everybody ? undefined : t('knowledge.scopeOwn')" :hint="t('knowledge.emptyHint')" />
      <ListPagination :list="list" :total="data.total" :page="data.page" :limit="data.limit" :shown="data.items.length" />
      <p class="muted">{{ t('common.timesUtc') }}</p>
    </template>
  </div>
</template>
