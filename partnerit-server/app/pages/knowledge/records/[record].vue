<script setup lang="ts">
// One Kubernetes cluster or cloud account (GET /api/manager/knowledge/records/<id>), read-only: what it is and how sure that is, the
// systems with their parts, the cores that reach it with the state of their login, the web panels reached through it, and the records that may be the same. What runs
// in it is on the page of each system, because a reader of one system sees only its part. Systems, contexts and related records
// that the reader may not read are counted, never named.
import type { RecordDetail } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const { systemWords } = useDirectory()
const route = useRoute()
const id = computed(() => param(route.params.record))
const { data, state, detail, reload } = useApi<RecordDetail>(() => ({ path: `/api/manager/knowledge/records/${segment(id.value)}` }))

const title = computed(() => (data.value ? (data.value.label ?? t(`knowledge.kind.${data.value.kind}`)) : t('knowledge.records.one')))
const crumbs = computed(() => [
  { to: '/knowledge', label: t('knowledge.title') },
  { to: '/knowledge/records', label: t('knowledge.records.title') },
])
const account = computed(() => data.value?.kind === 'cloud_account')
const nameOfSystem = (place: RecordDetail['placements'][number]) => systemWords(place.system_id, place.name, place) ?? t('knowledge.otherSystem')
/** One sentence about the mark: what it is and that a suggestion does nothing. */
const production = computed(() => {
  if (!data.value) return ''
  const { production: mark, placements } = data.value
  if (mark.confirmed) return account.value ? t('knowledge.records.productionAccount') : t('knowledge.records.productionCluster')
  const parts = placements.filter((place) => place.mark === 'confirmed')
  if (parts.length) return t('knowledge.records.productionPart', { systems: parts.map(nameOfSystem).join(', ') })
  return mark.record === 'suggested' || placements.some((place) => place.mark === 'suggested') ? t('knowledge.records.productionSuggested') : t('knowledge.records.notMarked')
})
/** The sentence of a relation: the account has only one. */
const relation = (value: string) => t(`knowledge.records.relation.${account.value ? 'same_account' : value}`)
const evidence = (kinds: string[]) => kinds.map((kind) => t(`knowledge.records.evidence.${kind === 'fingerprint' && account.value ? 'account' : kind}`)).join(', ')
</script>

<template>
  <div class="page">
    <PageHead :title="title" :crumbs="crumbs">
      <template v-if="data?.production.confirmed" #state><RecordProduction :record="data.production.record" /></template>
    </PageHead>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :back="{ to: '/knowledge/records', label: t('knowledge.records.backToList') }" @retry="reload" />
    <template v-else-if="data">
      <section class="panel facts" aria-labelledby="record-about">
        <h2 id="record-about">{{ t('knowledge.records.about') }}</h2>
        <dl>
          <dt>{{ t('knowledge.records.kind') }}</dt>
          <dd><span class="state-text"><AppIcon :name="recordIcon(data.kind)" /><span>{{ t(`knowledge.kind.${data.kind}`) }}</span></span></dd>
          <dt>{{ t('knowledge.records.provider') }}</dt>
          <dd><template v-if="data.provider">{{ label('knowledge.provider', data.provider) }}</template><span v-else class="muted">{{ t('knowledge.records.noProvider') }}</span></dd>
          <template v-if="data.about.eks">
            <dt>{{ t('knowledge.records.runsIn') }}</dt>
            <dd>
              <span class="cell-lines">
                <span>
                  {{ t('knowledge.kind.cloud_account') }}
                  <NuxtLink v-if="data.about.eks.record" :to="recordPage(data.about.eks.record.host_id)">{{ data.about.eks.record.label ?? data.about.eks.account }}</NuxtLink>{{ ' ' }}
                  <code v-if="data.about.eks.account">{{ data.about.eks.account }}</code>
                </span>
                <span v-if="data.about.eks.cluster">{{ t(`knowledge.records.${data.about.eks.service === 'aks' ? 'aksCluster' : data.about.eks.service === 'gke' ? 'gkeCluster' : 'eksCluster'}`) }} <code>{{ data.about.eks.cluster }}</code><template v-if="data.about.eks.region">, {{ t('knowledge.ways.region') }} <code>{{ data.about.eks.region }}</code></template></span>
              </span>
            </dd>
          </template>
          <template v-if="data.about.version">
            <dt>{{ t('knowledge.records.version') }}</dt>
            <dd>Kubernetes {{ data.about.version }}<template v-if="data.about.distribution"> ({{ data.about.distribution }})</template></dd>
          </template>
          <template v-if="data.about.account">
            <dt>{{ t('knowledge.records.accountNumber') }}</dt>
            <dd><code>{{ data.about.account }}</code><template v-if="data.about.alias"> ({{ data.about.alias }})</template></dd>
          </template>
          <template v-if="data.about.namespaces">
            <dt>{{ t('knowledge.records.namespaces') }}</dt>
            <dd>{{ t('knowledge.records.namespaceCount', { count: data.about.namespaces }) }}</dd>
          </template>
          <template v-if="data.addresses.length">
            <dt>{{ t('knowledge.records.address') }}</dt>
            <dd><span class="cell-lines"><code v-for="address in data.addresses" :key="address">{{ address }}</code></span></dd>
          </template>
          <dt>{{ t('knowledge.records.identity') }}</dt>
          <dd data-identity>
            <span class="cell-lines">
              <StateBadge group="recordIdentity" :value="data.identity" :plain="data.identity === 'confirmed'" />
              <span class="record-sentence">{{ t(`knowledge.records.identityOf.${data.kind}_${data.identity}`) }}</span>
            </span>
          </dd>
          <dt>{{ t('knowledge.records.productionColumn') }}</dt>
          <dd data-production-sentence class="record-sentence">{{ production }}</dd>
          <dt>{{ t('knowledge.lastSeen') }}</dt>
          <dd>
            <TimeUtc :value="data.last_seen_at" zone /><template v-if="data.last_seen_by.user">, <NamedRef :value="data.last_seen_by.user" :what="t('common.userId')" /></template><template v-if="data.last_seen_by.device">, {{ t('knowledge.records.fromDevice') }} <NamedRef :value="data.last_seen_by.device" :what="t('common.deviceId')" /></template>
          </dd>
          <dt>{{ t('knowledge.firstSeen') }}</dt>
          <dd><TimeUtc :value="data.first_seen_at" zone /></dd>
        </dl>
        <details class="disclosure">
          <summary>{{ t('knowledge.records.identifiers') }}</summary>
          <dl>
            <dt>{{ t('knowledge.records.recordId') }}</dt>
            <dd><CopyValue :value="data.host_id" :what="t('knowledge.records.recordId')" /></dd>
            <template v-for="print in data.fingerprints" :key="print.value">
              <dt>{{ label('knowledge.fingerprintKind', print.kind) }}</dt>
              <dd><CopyValue :value="print.value" :what="t('knowledge.fingerprintWhat')" /></dd>
            </template>
            <template v-if="data.authorities.length">
              <dt>{{ t('knowledge.records.authorities') }}</dt>
              <dd><span class="cell-lines"><code v-for="authority in data.authorities" :key="authority" class="fact-value">{{ authority }}</code></span></dd>
            </template>
          </dl>
        </details>
        <p class="facts-links">
          <NuxtLink :to="{ path: '/incidents', query: { host: id } }">{{ t('knowledge.records.incidents') }}</NuxtLink>
          <NuxtLink :to="{ path: '/audit', query: { host: id } }">{{ t('knowledge.records.audit') }}</NuxtLink>
        </p>
      </section>

      <section v-if="data.related.length || data.hidden_related" class="section" aria-labelledby="record-related">
        <div class="section-head"><h2 id="record-related">{{ t('knowledge.records.related') }}</h2></div>
        <ul class="record-related">
          <li v-for="other in data.related" :key="other.host_id" class="panel" :data-relation="other.relation">
            <p><RecordRef :id="other.host_id" :kind="other.kind" :name="other.label" /></p>
            <p class="record-sentence">{{ relation(other.relation) }}</p>
            <p class="muted">{{ t('knowledge.records.agrees') }} {{ evidence(other.evidence) }}. {{ t('knowledge.lastSeen') }}: <TimeUtc :value="other.last_seen_at" minutes zone /></p>
          </li>
        </ul>
        <p v-if="data.hidden_related" class="muted" data-hidden>{{ t('knowledge.records.hiddenRelated', { n: n(data.hidden_related) }) }}</p>
      </section>

      <section class="section" aria-labelledby="record-systems">
        <div class="section-head">
          <h2 id="record-systems">{{ t('knowledge.records.systems') }}</h2>
          <span class="count">{{ n(data.placements.length + data.hidden_placements) }}</span>
        </div>
        <div v-if="data.placements.length" class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">{{ t('common.system') }}</th>
                <th scope="col">{{ t('knowledge.records.part') }}</th>
                <th scope="col">{{ t('knowledge.records.productionColumn') }}</th>
                <th scope="col">{{ t('knowledge.records.contents') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="place in data.placements" :key="place.system_id">
                <th scope="row" :data-label="t('common.system')">
                  <NuxtLink :to="systemPage(place.system_id)">{{ nameOfSystem(place) }}</NuxtLink>
                  <span v-if="place.prefix" class="cell-sub"><code>{{ place.prefix }}</code></span>
                </th>
                <td :data-label="t('knowledge.records.part')"><RecordPart :scope="place.scope" :kind="data.kind" /></td>
                <td :data-label="t('knowledge.records.productionColumn')"><RecordProduction :record="data.production.record" :placement="place.mark" /></td>
                <td :data-label="t('knowledge.records.contents')"><NuxtLink :to="contentsLink(place.system_id, data.host_id)">{{ t('knowledge.records.showContents') }}</NuxtLink></td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else-if="!data.hidden_placements" class="muted">{{ t('knowledge.records.noSystem') }}</p>
        <p v-if="data.hidden_placements" class="muted" data-hidden>{{ t('knowledge.records.hiddenSystems', { n: n(data.hidden_placements) }) }}</p>
      </section>

      <section class="section" aria-labelledby="record-ways">
        <div class="section-head">
          <h2 id="record-ways">{{ t('knowledge.ways.title') }}</h2>
          <span class="count">{{ n(data.ways.length + data.hidden_ways) }}</span>
        </div>
        <p class="muted">{{ t('knowledge.ways.lead') }}</p>
        <RecordWays v-if="data.ways.length" :entries="data.ways" :label="t('knowledge.ways.title')" />
        <p v-else-if="!data.hidden_ways" class="muted">{{ t('knowledge.ways.empty') }}</p>
        <p v-if="data.hidden_ways" class="muted" data-hidden>{{ t('knowledge.ways.hidden', { n: n(data.hidden_ways) }) }}</p>
      </section>

      <section v-if="data.panels.length || data.hidden_panels" class="section" aria-labelledby="record-panels">
        <div class="section-head">
          <h2 id="record-panels">{{ t('knowledge.panels.title') }}</h2>
          <span class="count">{{ n(data.panels.length + data.hidden_panels) }}</span>
        </div>
        <HostAccess v-if="data.panels.length" :entries="data.panels" :label="t('knowledge.panels.title')" />
        <p v-if="data.hidden_panels" class="muted" data-hidden>{{ t('knowledge.panels.hidden', { n: n(data.hidden_panels) }) }}</p>
      </section>
    </template>
  </div>
</template>
