<script setup lang="ts">
// One system of the knowledge base: its hosts, its facts with the command each was read with and when, and its
// documents (GET /api/manager/knowledge/systems/<system>; the facts with their filters and pages come from
// GET .../systems/<system>/facts). The system is named by the registry when a station uploaded an entry for it.
// The agents' facts are listed with the collectors' (one row per host and key): a key only an agent recorded is a row of
// its own, an agent's fact of a key a collector has stands beside the collector's, and a differing value is marked as a
// conflict with both values shown. The counts of facts (per system, per host) are the collected facts only: the API
// counts no agents' facts, and a count made from one page of the list would be wrong, so the headers say "collected".
// The ways into the hosts (the access entries: SSH, RDP, VNC and web panels) are listed in their own section, read-only
// (GET .../systems/<system>/access), each with its sources and the marks of a conflict, an outdated or an unconfirmed entry.
// A host may be in several systems: the other systems of each host (`system_ids`, `shared`) come in the system's own
// answer and are shown as information, "also in"; those the reader may not read are only counted (`hidden_systems`). A Kubernetes cluster or a cloud account is no machine: it stands in a
// section of its own with the part this system has of it, what it holds in tables (RecordContents.vue), and the
// contexts and profiles of the cores that reach it apart from the ways into machines. The collision badge means only that another system uses the prefix.
import type { Fact, HostAccess, Page, SystemDetail } from '~/utils/api-types'
import type { AlsoIn } from '~/utils/knowledge'

const { t, n } = useI18n()
const { hostName, systemName, systemWords } = useDirectory()
const workspaces = useWorkspaces()
const route = useRoute()
const id = computed(() => param(route.params.system))
const api = computed(() => `/api/manager/knowledge/systems/${segment(id.value)}`)
const { data, state, detail, reload } = useApi<SystemDetail>(() => ({ path: api.value }))

const list = useListQuery({ filters: ['host', 'prefix', 'q', 'history', 'include_gone'], sorts: ['key', 'collected_at'], defaultSort: 'key', defaultOrder: 'asc', descendingFirst: ['collected_at'] })
const facts = useApi<Page<Fact>>(() => ({ path: `${api.value}/facts`, query: list.apiQuery.value }), {
  announce: (page) => (page.total ? t('knowledge.factsFound', { count: n(page.total) }) : t('knowledge.factsEmpty')),
})

provide('sender-said', computed(() => oneSender(facts.data.value?.items ?? []) !== null))

const access = useApi<{ v: number; hosts: HostAccess[] }>(() => ({ path: `${api.value}/access` }))

const system = computed(() => data.value?.system ?? null)
const title = computed(() => {
  if (system.value?.unassigned || id.value === UNASSIGNED_SYSTEM) return t('knowledge.unassigned')
  // Until the server has answered, and when it knows no such system, the page does not claim anything about a name.
  if (!system.value) return t('knowledge.system')
  return system.value.name ? t('knowledge.one', { name: systemWords(id.value, system.value.name, system.value) }) : t('knowledge.oneUnnamed')
})
const crumbs = computed(() => [{ to: '/knowledge', label: t('knowledge.title') }])
/** The machines of the system, and beside them its clusters and cloud accounts, each with the part this system has of it. */
const machines = computed(() => (data.value?.hosts ?? []).filter((host) => !isTarget(host)))
const targets = computed(() => (data.value?.hosts ?? []).filter(isTarget).sort((a, b) => recordLabel(a).localeCompare(recordLabel(b))))
const hostOptions = computed(() => [
  ...machines.value.map((host) => ({ value: host.host_id, label: recordLabel(host) })),
  ...targets.value.map((record) => ({ value: record.host_id, label: `${recordLabel(record)} (${t(`knowledge.kind.${record.kind}`)})` })),
])
const recordOf = (hostId: string | null) => data.value?.hosts.find((host) => host.host_id === hostId) ?? null
const nameOf = (hostId: string | null) => {
  const record = recordOf(hostId)
  return record && isTarget(record) ? recordLabel(record) : (record?.given_name ?? record?.machine_name ?? null)
}
/** The label of the column and the filter that name where a fact is from: "Host" while the system has machines only. */
const whereLabel = computed(() => (targets.value.length ? t('knowledge.member') : t('knowledge.host')))
/** The ways into machines, and the contexts and profiles of cores: two different things, so two tables. */
const accessHosts = computed(() => (access.data.value?.hosts ?? []).map((host) => ({ ...host, entries: host.entries.filter((entry) => !isBinding(entry)) })).filter((host) => host.entries.length))
const accessTargets = computed(() => (access.data.value?.hosts ?? []).filter((host) => host.entries.some(isBinding)))
const nameOfFact = (key: string, hostId: string | null) => {
  const record = recordOf(hostId)
  const name = record && isTarget(record) ? factName(key) : null
  return name ? t(`knowledge.factName.${name}`) : null
}
/** With the history shown, or the facts that are gone: the column that says which row is which. */
const withState = computed(() => list.values.value.history !== '' || list.values.value.include_gone !== '')
const superseded = computed(() => new Set((facts.data.value?.items ?? []).map((fact) => fact.supersedes).filter(Boolean)))

const hiddenSystems = (hostId: string): number => data.value?.hosts.find((h) => h.host_id === hostId)?.hidden_systems ?? 0
function otherSystems(hostId: string): AlsoIn[] {
  const host = data.value?.hosts.find((h) => h.host_id === hostId)
  return host ? alsoIn({ system_id: id.value, shared: host.shared }, { host_id: host.host_id, system_ids: host.system_ids }) : []
}
</script>

<template>
  <div class="page">
    <PageHead :title="title" :crumbs="crumbs">
      <template v-if="system?.collision" #state>
        <NuxtLink class="badge badge-warning" :to="{ path: '/knowledge/registry', query: { q: id, collisions: '1' } }"><AppIcon name="conflict" /><span>{{ t('knowledge.collision') }}</span></NuxtLink>
      </template>
    </PageHead>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :back="{ to: '/knowledge', label: t('knowledge.backToList') }" @retry="reload" />
    <template v-else-if="system && data">
      <section class="panel facts" aria-labelledby="system-about">
        <h2 id="system-about">{{ t('knowledge.about') }}</h2>
        <dl>
          <dt>{{ t('common.name') }}</dt>
          <dd><template v-if="system.name">{{ system.name }}</template><span v-else class="muted">{{ system.unassigned ? t('knowledge.unassignedText') : t('knowledge.noName') }}</span></dd>
          <dt>{{ t('common.identifier') }}</dt>
          <dd><CopyValue :value="system.system_id" :what="t('common.systemId')" /></dd>
          <dt>{{ t('knowledge.prefix') }}</dt>
          <dd><code v-if="system.prefix">{{ system.prefix }}</code><NoValue v-else /></dd>
          <template v-if="workspaces.any.value && !system.unassigned">
            <dt>{{ t('workspaces.one') }}</dt>
            <dd><NuxtLink v-if="workspaces.path(system.workspace)" :to="{ path: '/knowledge', query: { workspace: system.workspace } }">{{ workspaces.path(system.workspace) }}</NuxtLink><span v-else class="muted">{{ t('workspaces.none') }}</span></dd>
          </template>
          <dt>{{ t('knowledge.area') }}</dt>
          <dd><span v-if="system.areas?.length" class="tags" data-testid="system-areas"><span v-for="a in system.areas" :key="a" class="tag">{{ a }}</span></span><NoValue v-else /></dd>
          <dt>{{ t('knowledge.firstSeen') }}</dt>
          <dd><TimeUtc :value="system.first_seen_at" zone /></dd>
          <dt>{{ t('knowledge.lastSeen') }}</dt>
          <dd><TimeUtc :value="system.last_seen_at" zone /></dd>
        </dl>
        <p class="facts-links">
          <NuxtLink :to="{ path: '/incidents', query: { system: id } }">{{ t('knowledge.incidentsOf') }}</NuxtLink>
          <NuxtLink :to="{ path: '/issues', query: { system: id } }">{{ t('knowledge.issuesOf') }}</NuxtLink>
          <NuxtLink :to="{ path: '/audit', query: { system: id } }">{{ t('knowledge.auditOf') }}</NuxtLink>
        </p>
      </section>

      <section v-if="machines.length || !targets.length" class="section" aria-labelledby="system-hosts">
        <div class="section-head">
          <h2 id="system-hosts">{{ t('knowledge.hosts') }}</h2>
          <span class="count">{{ n(machines.length) }}</span>
        </div>
        <p v-if="!machines.length" class="muted">{{ t('knowledge.hostsEmpty') }}</p>
        <div v-else class="table-wrap">
          <table class="data-table wide">
            <thead>
              <tr>
                <th scope="col">{{ t('knowledge.host') }}</th>
                <th scope="col">{{ t('knowledge.identity') }}</th>
                <th scope="col" class="num">{{ t('knowledge.facts') }}</th>
                <th scope="col">{{ t('knowledge.alsoInColumn') }}</th>
                <th scope="col">{{ t('knowledge.firstSeen') }}</th>
                <th scope="col">{{ t('knowledge.lastSeen') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="host in machines" :key="host.host_id">
                <th scope="row" :data-label="t('knowledge.host')">
                  <span class="cell-lines">
                    <span v-if="host.given_name || host.machine_name">{{ recordLabel(host) }}<HostClones :of="host.duplicate_of" mark /></span>
                    <CopyValue :value="host.host_id" :what="t('common.hostId')" short width="14rem" />
                    <HostClones :of="host.duplicate_of" />
                  </span>
                </th>
                <td :data-label="t('knowledge.identity')"><HostIdentity :addresses="host.addresses" :fingerprints="host.fingerprints" /></td>
                <td class="num" :data-label="t('knowledge.facts')">
                  <NuxtLink :to="list.location({ host: host.host_id, page: 1 })">{{ n(host.current_facts) }}</NuxtLink>
                </td>
                <td :data-label="t('knowledge.alsoInColumn')">
                  <ul v-if="otherSystems(host.host_id).length || hiddenSystems(host.host_id)" class="plain-list" data-also-in>
                    <li v-for="other in otherSystems(host.host_id)" :key="`${other.system_id}/${other.other_host_id ?? ''}`">
                      <NuxtLink :to="systemPage(other.system_id)">{{ systemName(other.system_id) ?? t('knowledge.otherSystem') }}</NuxtLink>
                      <span v-if="other.other_host_id" class="cell-sub">{{ t('knowledge.asHost') }} <CopyValue :value="other.other_host_id" :what="t('common.hostId')" short width="8rem" /></span>
                    </li>
                    <li v-if="hiddenSystems(host.host_id)" class="muted" data-hidden>{{ t('knowledge.alsoInHidden', { n: n(hiddenSystems(host.host_id)) }) }}</li>
                  </ul>
                  <NoValue v-else />
                </td>
                <td :data-label="t('knowledge.firstSeen')"><TimeUtc :value="host.first_seen_at" minutes /></td>
                <td :data-label="t('knowledge.lastSeen')"><TimeUtc :value="host.last_seen_at" minutes /></td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section v-if="targets.length" class="section" aria-labelledby="system-records">
        <div class="section-head">
          <h2 id="system-records">{{ t('knowledge.records.title') }}</h2>
          <span class="count">{{ n(targets.length) }}</span>
        </div>
        <div class="table-wrap">
          <table class="data-table wide">
            <thead>
              <tr>
                <th scope="col">{{ t('common.name') }}</th>
                <th scope="col">{{ t('knowledge.records.partHere') }}</th>
                <th scope="col">{{ t('knowledge.records.productionColumn') }}</th>
                <th scope="col" class="num">{{ t('knowledge.facts') }}</th>
                <th scope="col">{{ t('knowledge.alsoInColumn') }}</th>
                <th scope="col">{{ t('knowledge.lastSeen') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="record in targets" :key="record.host_id" :data-record="record.host_id">
                <th scope="row" :data-label="t('common.name')">
                  <RecordRef :id="record.host_id" :kind="record.kind!" :name="recordLabel(record)" :provider="record.provider" words>
                    <StateBadge v-if="record.identity === 'not_confirmed'" group="recordIdentity" :value="record.identity" />
                  </RecordRef>
                </th>
                <td :data-label="t('knowledge.records.partHere')"><RecordPart :scope="record.scope" :kind="record.kind!" /></td>
                <td :data-label="t('knowledge.records.productionColumn')"><RecordProduction :record="record.production?.record ?? null" :placement="record.production?.placement" /></td>
                <td class="num" :data-label="t('knowledge.facts')"><NuxtLink :to="list.location({ host: record.host_id, page: 1 })">{{ n(record.current_facts) }}</NuxtLink></td>
                <td :data-label="t('knowledge.alsoInColumn')">
                  <ul v-if="otherSystems(record.host_id).length || hiddenSystems(record.host_id)" class="plain-list" data-also-in>
                    <li v-for="other in otherSystems(record.host_id)" :key="`${other.system_id}/${other.other_host_id ?? ''}`">
                      <NuxtLink v-if="systemName(other.system_id)" :to="systemPage(other.system_id)">{{ systemName(other.system_id) }}</NuxtLink>
                      <template v-else>{{ t('knowledge.otherSystem') }}</template>
                      <span v-if="other.other_host_id" class="cell-sub">{{ t('knowledge.asRecord') }} <NuxtLink :to="recordPage(other.other_host_id)">{{ hostName(other.other_host_id) ?? t('knowledge.otherRecord') }}</NuxtLink></span>
                    </li>
                    <li v-if="hiddenSystems(record.host_id)" class="muted" data-hidden>{{ t('knowledge.alsoInHidden', { n: n(hiddenSystems(record.host_id)) }) }}</li>
                  </ul>
                  <NoValue v-else />
                </td>
                <td :data-label="t('knowledge.lastSeen')"><TimeUtc :value="record.last_seen_at" minutes /></td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section v-if="targets.length" id="system-contents" class="section" aria-labelledby="system-contents-title">
        <div class="section-head">
          <h2 id="system-contents-title">{{ t('knowledge.contents.heading') }}</h2>
        </div>
        <p class="muted">{{ t('knowledge.contents.lead') }}</p>
        <RecordContents v-for="record in targets" :key="record.host_id" :system="id" :record="record" :open="targets.length === 1 || route.query.record === record.host_id" />
      </section>

      <section class="section" aria-labelledby="system-access">
        <div class="section-head">
          <h2 id="system-access">{{ t('knowledge.access.title') }}</h2>
        </div>
        <p v-if="machines.length || !targets.length" class="muted">{{ t('knowledge.access.lead') }}</p>
        <ViewState v-if="access.state.value !== 'ready'" :state="access.state.value" :detail="access.detail.value" @retry="access.reload" />
        <template v-else>
          <HostAccess v-if="accessHosts.length" :hosts="accessHosts" />
          <p v-else-if="machines.length || !targets.length" class="muted">{{ t('knowledge.access.empty') }}</p>
          <template v-if="targets.length">
            <h3>{{ t('knowledge.ways.title') }}</h3>
            <p class="muted">{{ accessTargets.length ? t('knowledge.ways.lead') : t('knowledge.ways.empty') }}</p>
            <RecordWays v-if="accessTargets.length" :hosts="accessTargets" :label="t('knowledge.ways.title')" />
          </template>
        </template>
      </section>

      <section class="section" aria-labelledby="system-facts">
        <div class="section-head">
          <h2 id="system-facts">{{ t('knowledge.factsTitle') }}</h2>
        </div>
        <FilterForm :list="list" :label="t('knowledge.factsFilters')">
          <template #default="{ form }">
            <FieldSelect v-model="form.host" name="host" :label="whereLabel" :options="hostOptions" />
            <FieldText v-model="form.prefix" name="prefix" :label="t('knowledge.keyPrefix')" mono />
            <FieldText v-model="form.q" name="q" type="search" :label="t('knowledge.keyContains')" mono />
            <FieldCheck v-model="form.history" name="history" :label="t('knowledge.history')" />
            <FieldCheck v-model="form.include_gone" name="include_gone" :label="t('knowledge.gone')" />
          </template>
        </FilterForm>

        <ViewState v-if="facts.state.value !== 'ready'" :state="facts.state.value" :detail="facts.detail.value" :cleared="list.cleared.value" @retry="facts.reload" />
        <template v-else-if="facts.data.value">
          <SenderHint :facts="facts.data.value.items" />
          <div v-if="facts.data.value.items.length" class="table-wrap">
            <table class="data-table wide" :aria-busy="facts.busy.value">
              <caption>{{ t('knowledge.factsCaption', { count: n(facts.data.value.total) }) }}</caption>
              <thead>
                <tr>
                  <SortHeader :list="list" column="key" :label="t('knowledge.key')" />
                  <th scope="col" class="col-main">{{ t('knowledge.value') }}</th>
                  <th scope="col">{{ whereLabel }}</th>
                  <th scope="col">{{ t('knowledge.source') }}</th>
                  <SortHeader :list="list" column="collected_at" :label="t('knowledge.collected')" />
                  <th scope="col">{{ t('knowledge.confidence') }}</th>
                  <th v-if="withState" scope="col">{{ t('knowledge.factState') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="fact in facts.data.value.items" :key="fact.fact_id">
                  <th scope="row" :data-label="t('knowledge.key')">
                    <span v-if="nameOfFact(fact.key, fact.host_id)" class="fact-name">{{ nameOfFact(fact.key, fact.host_id) }}</span>
                    <DottedName :value="fact.key" />
                  </th>
                  <td :data-label="t('knowledge.value')">
                    <div v-if="fact.conflict && fact.agent" class="fact-conflict" data-fact-conflict>
                      <span class="badge badge-warning"><AppIcon name="conflict" /><span>{{ t('knowledge.conflict') }}</span></span>
                      <dl class="fact-sides">
                        <dt>{{ t('knowledge.collectorSays') }}</dt>
                        <dd><FactValue :value="fact.collected_value ?? fact.value" /><FactSender :facts="[fact]" /></dd>
                        <dt>{{ t('knowledge.agentSays') }}</dt>
                        <dd><FactValue :value="fact.agent.value" :cleared="isClearedAccess(fact.key, fact.agent.value)" /><FactSender :facts="[fact.agent]" /></dd>
                      </dl>
                    </div>
                    <template v-else><FactValue :value="fact.value" :cleared="isClearedAccess(fact.key, fact.value)" /><FactSender :facts="[fact]" /></template>
                  </td>
                  <td :data-label="whereLabel"><HostRef :id="fact.host_id" :name="fact.host_name ?? nameOf(fact.host_id)" :kind="recordOf(fact.host_id)?.kind" :with-id="false" /></td>
                  <td class="col-sources" :data-label="t('knowledge.source')" :data-source="fact.source ?? 'collected'">
                    <AgentSource v-if="fact.source === 'agent' && fact.agent" :agent="fact.agent" />
                    <template v-else>
                      <CommandText v-if="fact.command" :text="fact.command" />
                      <NoValue v-else />
                      <span v-if="fact.collector" class="cell-sub">{{ t('knowledge.collector') }}: <code>{{ fact.collector }}</code></span>
                      <AgentSource v-if="fact.agent" :agent="fact.agent" also />
                    </template>
                  </td>
                  <td :data-label="t('knowledge.collected')"><TimeUtc :value="fact.collected_at" minutes /></td>
                  <td class="nowrap" :data-label="t('knowledge.confidence')"><StateBadge v-if="fact.confidence" group="confidence" :value="fact.confidence" plain /><NoValue v-else /></td>
                  <td v-if="withState" :data-label="t('knowledge.factState')">
                    <span v-if="fact.gone_at" class="badge"><AppIcon name="minus-circle" /><span>{{ t('knowledge.goneAt', { when: utcTime(fact.gone_at, false) }) }}</span></span>
                    <span v-else-if="superseded.has(fact.fact_id)" class="state-text"><AppIcon name="clock" /><span>{{ t('knowledge.superseded') }}</span></span>
                    <NoValue v-else />
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <ListEmpty v-else-if="facts.data.value.total === 0" :list="list" :empty="t('knowledge.factsEmpty')" :hint="t('knowledge.factsEmptyHint')" />
          <ListPagination :list="list" :total="facts.data.value.total" :page="facts.data.value.page" :limit="facts.data.value.limit" :shown="facts.data.value.items.length" />
        </template>
      </section>

      <section class="section" aria-labelledby="system-documents">
        <div class="section-head">
          <h2 id="system-documents">{{ t('knowledge.documentsTitle') }}</h2>
          <span class="count">{{ n(data.documents.length) }}</span>
        </div>
        <p v-if="!data.documents.length" class="muted">{{ t('knowledge.documentsEmpty') }}</p>
        <div v-else class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">{{ t('knowledge.document') }}</th>
                <th scope="col" class="num">{{ t('knowledge.versions') }}</th>
                <th scope="col" class="num">{{ t('knowledge.notes') }}</th>
                <th scope="col">{{ t('knowledge.latest') }}</th>
                <th scope="col">{{ t('common.hash') }}</th>
                <th scope="col" class="num">{{ t('common.size') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="document in data.documents" :key="document.document_id">
                <th scope="row" :data-label="t('knowledge.document')"><NuxtLink :to="documentPage(document.document_id)"><DocumentName :id="document.document_id" /></NuxtLink></th>
                <td class="num" :data-label="t('knowledge.versions')">{{ n(document.versions) }}</td>
                <td class="num" :data-label="t('knowledge.notes')">{{ n(document.notes) }}</td>
                <td :data-label="t('knowledge.latest')">
                  <template v-if="document.latest">
                    <NuxtLink :to="versionPage(document.document_id, document.latest.version)">{{ t('knowledge.versionNumber', { version: document.latest.version }) }}</NuxtLink>
                    <span class="cell-sub"><TimeUtc :value="document.latest.at" minutes /></span>
                  </template>
                  <NoValue v-else />
                </td>
                <td :data-label="t('common.hash')"><CopyValue v-if="document.latest?.sha256" :value="document.latest.sha256" :what="t('knowledge.hashWhat')" short width="12rem" /><NoValue v-else /></td>
                <td class="num" :data-label="t('common.size')"><template v-if="document.latest?.bytes != null">{{ byteSize(document.latest.bytes, n) }}</template><NoValue v-else /></td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="muted">{{ t('knowledge.noText') }} {{ t('common.timesUtc') }}</p>
      </section>
    </template>
  </div>
</template>
