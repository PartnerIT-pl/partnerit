<script setup lang="ts">
// The organisation's registry of systems and hosts (GET /api/manager/knowledge/registry): what each station said about
// the systems it made or attached to. The server merges nothing. A machine may be in several systems (owner's decision,
// 2026-12-10): under each host the other systems it is in are named as information ("also in"), with the other
// station's host record when it is another record of the same machine. The only collision is a prefix used by two
// systems; this view names both sides of it, so that a person can decide what to do on the stations. A host that is a
// clone (same SSH host key or RDP certificate as a host of another name, job-7t6) is marked after its name and says
// which hosts share its keys (HostClones.vue).
// Systems the reader may not read come as a number: the page says that there are such systems, and never which.
import type { Page, RegistryHost, RegistryRow } from '~/utils/api-types'

const { t, n } = useI18n()
const { hostName, systemWords } = useDirectory()
const { everybody } = useSession()
/** An operator's list holds a part of what was uploaded, so an empty one says nothing about the others. */
const empty = computed(() => (everybody.value ? t('knowledge.registryEmpty') : t('knowledge.emptyOwn')))
const list = useListQuery({
  filters: ['q', 'workspace', 'collisions'],
  sorts: ['last_seen_at', 'first_seen_at', 'name', 'prefix'],
  defaultSort: 'last_seen_at',
  defaultOrder: 'desc',
  descendingFirst: ['last_seen_at', 'first_seen_at'],
})
const workspaces = useWorkspaces()
/** How many systems the list holds: the whole registry, or those the filters let through. */
const counted = (total: number) => t(list.active.value.length ? 'knowledge.registryMatching' : 'knowledge.registryCaption', { count: n(total) })
const { data, state, detail, busy, reload } = useApi<Page<RegistryRow>>(() => ({ path: '/api/manager/knowledge/registry', query: list.apiQuery.value }), {
  announce: (page) => (page.total ? counted(page.total) : empty.value),
})
const section = computed(() => ({ label: t('nav.knowledge'), views: KNOWLEDGE_VIEWS.map((view) => ({ to: view.to, label: t(view.label) })) }))

/** The other system of a collision, by its name when one of the rows of this page or the registry knows it. */
const nameOf = (id: string) => {
  const row = data.value?.items.find((item) => item.system_id === id)
  return systemWords(id, row?.name, row)
}
/** The machines of a system, then its clusters and accounts. */
const membersOf = (row: RegistryRow) => [...row.hosts.filter((host) => !isTarget(host)), ...row.hosts.filter(isTarget)]
const othersOf = (row: RegistryRow, host: RegistryHost) => alsoIn(row, host).length + (host.hidden_systems ?? 0)
const collides = (row: RegistryRow) => Boolean(row.collision && (row.collision.prefix.length || row.collision.hidden))
const inRegistry = (id: string) => ({ path: '/knowledge/registry', query: { q: id } })
</script>

<template>
  <div class="page">
    <PageHead :title="t('knowledge.registryTitle')" :section="section" :lead="t('knowledge.registryLead')" />

    <FilterForm :list="list" :label="t('knowledge.registryFilters')">
      <template #default="{ form }">
        <FieldText v-model="form.q" name="q" type="search" :label="t('knowledge.search')" :span="2" />
        <FieldWorkspace v-model="form.workspace" />
        <FieldCheck v-model="form.collisions" name="collisions" :label="t('knowledge.onlyCollisions')" />
      </template>
    </FilterForm>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :cleared="list.cleared.value" @retry="reload" />
    <template v-else-if="data">
      <div v-if="data.items.length" class="table-wrap">
        <table class="data-table wide" :aria-busy="busy">
          <caption>{{ counted(data.total) }}</caption>
          <thead>
            <tr>
              <SortHeader :list="list" column="name" :label="t('knowledge.system')" />
              <SortHeader :list="list" column="prefix" :label="t('knowledge.prefix')" />
              <th v-if="workspaces.any.value" scope="col">{{ t('workspaces.one') }}</th>
              <th scope="col">{{ t('knowledge.area') }}</th>
              <th scope="col">{{ t('knowledge.createdBy') }}</th>
              <th scope="col">{{ t('knowledge.members') }}</th>
              <th scope="col">{{ t('knowledge.collision') }}</th>
              <SortHeader :list="list" column="last_seen_at" :label="t('knowledge.lastSeen')" />
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in data.items" :key="row.system_id" :data-collision="collides(row) ? 'yes' : 'no'" :data-shared="row.hosts.filter((host) => othersOf(row, host)).length">
              <th scope="row" :data-label="t('knowledge.system')">
                <span class="cell-lines">
                  <span v-if="row.name">{{ row.name }}</span>
                  <CopyValue :value="row.system_id" :what="t('common.systemId')" short width="12rem" />
                  <NuxtLink class="cell-sub" :to="systemPage(row.system_id)">{{ t('knowledge.knowledgeOf') }}</NuxtLink>
                </span>
              </th>
              <td :data-label="t('knowledge.prefix')"><code v-if="row.prefix">{{ row.prefix }}</code><NoValue v-else /></td>
              <td v-if="workspaces.any.value" class="cell-text" :data-label="t('workspaces.one')"><template v-if="workspaces.path(row.workspace)">{{ workspaces.path(row.workspace) }}</template><NoValue v-else /></td>
              <td :data-label="t('knowledge.area')"><span v-if="row.areas.length" class="tags" data-testid="registry-areas"><span v-for="a in row.areas" :key="a" class="tag">{{ a }}</span></span><NoValue v-else /></td>
              <td :data-label="t('knowledge.createdBy')">
                <span class="cell-stack">
                  <span v-if="row.adopted" class="badge" :title="t('knowledge.adoptedHint')"><AppIcon name="link" /><span>{{ t('knowledge.adopted') }}</span></span>
                  <!-- Who: the user as the station names them, then the account and the device that uploaded the entry. -->
                  <span v-if="row.created.by">{{ row.created.by }}</span>
                  <span v-if="row.created.user" :class="{ 'cell-sub': row.created.by }"><NamedRef :value="row.created.user" :what="t('common.userId')" /></span>
                  <span v-if="row.created.device" class="cell-sub"><NamedRef :value="row.created.device" :what="t('common.deviceId')" /></span>
                  <span class="cell-sub"><TimeUtc :value="row.created.at ?? row.first_seen_at" minutes /></span>
                </span>
              </td>
              <td :data-label="t('knowledge.members')">
                <ul v-if="row.hosts.length" class="plain-list hosts-list">
                  <li v-for="host in membersOf(row)" :key="host.host_id" :data-kind="host.kind ?? 'host'">
                    <!-- A cluster or an account: no machine, so no clones and no host keys; its fingerprint is on its page. -->
                    <template v-if="isTarget(host)">
                      <RecordRef :id="host.host_id" :kind="host.kind!" :name="recordLabel(host)" :provider="host.provider" words />
                      <span class="cell-sub"><RecordPart :scope="host.scope" :kind="host.kind!" /></span>
                      <RecordProduction v-if="host.production?.confirmed" :record="host.production.record" :placement="host.production.placement" />
                      <StateBadge v-if="host.identity === 'not_confirmed'" group="recordIdentity" :value="host.identity" />
                    </template>
                    <template v-else>
                      <span v-if="host.given_name || host.machine_name"><strong>{{ recordLabel(host) }}</strong><HostClones :of="host.duplicate_of" mark /></span>
                      <CopyValue :value="host.host_id" :what="t('common.hostId')" short width="10rem" />
                      <HostIdentity :addresses="host.addresses" :fingerprints="host.fingerprints" />
                      <HostClones :of="host.duplicate_of" />
                    </template>
                    <div v-if="othersOf(row, host)" class="also-in" data-also-in>
                      <span class="muted">{{ t('knowledge.alsoIn') }}</span>
                      <ul class="plain-list">
                        <li v-for="other in alsoIn(row, host)" :key="`${other.system_id}/${other.other_host_id ?? ''}`">
                          <NuxtLink :to="inRegistry(other.system_id)">{{ nameOf(other.system_id) ?? t('knowledge.otherSystem') }}</NuxtLink>
                          <span v-if="other.other_host_id && isTarget(host)"><span class="muted">{{ t('knowledge.asRecord') }}</span> <NuxtLink :to="recordPage(other.other_host_id)">{{ hostName(other.other_host_id) ?? t('knowledge.otherRecord') }}</NuxtLink></span>
                          <template v-else-if="other.other_host_id"><span class="muted">{{ t('knowledge.asHost') }}</span> <CopyValue :value="other.other_host_id" :what="t('common.hostId')" short width="8rem" /></template>
                        </li>
                        <li v-if="host.hidden_systems" data-hidden>{{ t('knowledge.alsoInHidden', { n: n(host.hidden_systems) }) }}</li>
                      </ul>
                    </div>
                  </li>
                </ul>
                <span v-else class="muted">{{ t('knowledge.noHosts') }}</span>
              </td>
              <td :data-label="t('knowledge.collision')">
                <div v-if="row.collision && collides(row)" class="collision">
                  <span class="badge badge-warning"><AppIcon name="conflict" /><span>{{ t('knowledge.collision') }}</span></span>
                  <div>
                    <p>{{ t('knowledge.samePrefix', { prefix: row.prefix ?? '' }) }}</p>
                    <ul class="plain-list">
                      <li v-for="other in row.collision.prefix" :key="other">
                        <NuxtLink :to="inRegistry(other)">{{ nameOf(other) ?? t('knowledge.otherSystem') }}</NuxtLink>
                        <CopyValue :value="other" :what="t('common.systemId')" short width="10rem" />
                      </li>
                      <li v-if="row.collision.hidden" data-hidden>{{ t('knowledge.collisionHidden', { n: n(row.collision.hidden) }) }}</li>
                    </ul>
                  </div>
                </div>
                <span v-else class="state-text"><AppIcon name="check" /><span>{{ t('knowledge.noCollision') }}</span></span>
              </td>
              <td :data-label="t('knowledge.lastSeen')"><TimeUtc :value="row.last_seen_at" minutes /></td>
            </tr>
          </tbody>
        </table>
      </div>
      <ListEmpty v-else-if="data.total === 0" :list="list" :empty="empty" :scope="everybody ? undefined : t('knowledge.scopeOwn')" :hint="t('knowledge.registryEmptyHint')" />
      <ListPagination :list="list" :total="data.total" :page="data.page" :limit="data.limit" :shown="data.items.length" />
      <p class="muted">{{ t('common.timesUtc') }}</p>
    </template>
  </div>
</template>
