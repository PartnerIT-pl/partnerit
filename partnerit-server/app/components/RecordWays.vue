<script setup lang="ts">
// How cores reach clusters and cloud accounts: one row per context (kubectl) or profile (aws) of a core, with the account it signs in
// as, its rights, and the state of the login at the last check. Read-only: the server contacts no cluster and no account, so the
// state is never newer than the check of the core. `records` names the record in the first column (a system's page); without it
// all entries are of one record (the record's own page).
import type { AccessEntry, HostAccess } from '~/utils/api-types'

const props = defineProps<{ hosts?: HostAccess[]; entries?: AccessEntry[]; label: string }>()
const { t, te } = useI18n()
const label = useLabel()

const rows = computed(() =>
  props.hosts
    ? props.hosts.flatMap((host) => host.entries.filter(isBinding).map((entry, index) => ({ host, first: index === 0, entry, binding: entry.binding! })))
    : (props.entries ?? []).filter(isBinding).map((entry) => ({ host: null, first: false, entry, binding: entry.binding! })),
)
/** What the state means for the agents of the core, where the words of the state do not say it. */
const meaning = (state: string | null) => (state && te(`knowledge.ways.meaning.${state}`) ? t(`knowledge.ways.meaning.${state}`) : '')
/** The names of the roles of Kubernetes (view, edit, admin) stay; the core's own two words are translated. */
const right = (what: string) => (what === 'none' ? t('knowledge.ways.noRights') : what === 'limited' ? t('knowledge.ways.limitedRights') : what)
</script>

<template>
  <div class="table-wrap">
    <table class="data-table wide" :aria-label="props.label">
      <thead>
        <tr>
          <th v-if="hosts" scope="col">{{ t('knowledge.records.one') }}</th>
          <th scope="col">{{ t('knowledge.ways.core') }}</th>
          <th scope="col">{{ t('knowledge.ways.entry') }}</th>
          <th scope="col">{{ t('knowledge.ways.account') }}</th>
          <th scope="col">{{ t('knowledge.ways.lastCheck') }}</th>
          <th scope="col">{{ t('knowledge.access.sources') }}</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="{ host, first, entry, binding } in rows" :key="`${host?.host_id}/${entry.protocol}/${entry.id}`" data-record-way :data-protocol="entry.protocol" :data-state="binding.state ?? 'unchecked'">
          <td v-if="hosts" :data-label="t('knowledge.records.one')">
            <RecordRef v-if="host && first" :id="host.host_id" :kind="host.kind ?? 'cluster'" :name="recordLabel(host)" />
            <span v-else-if="host" class="muted">{{ recordLabel(host) }}</span>
          </td>
          <th scope="row" :data-label="t('knowledge.ways.core')"><template v-if="binding.core">{{ coreName(binding.core) }}</template><NoValue v-else /></th>
          <td :data-label="t('knowledge.ways.entry')">
            <span class="cell-lines">
              <span><span class="muted">{{ entry.protocol === 'cloud' ? t('knowledge.ways.profile') : t('knowledge.ways.context') }}</span> <code v-if="binding.context ?? binding.profile" class="fact-value">{{ binding.context ?? binding.profile }}</code><NoValue v-else /></span>
              <span v-if="entry.label" class="cell-sub">{{ entry.label }}</span>
              <span v-if="binding.config" class="cell-sub"><code>{{ binding.config }}</code></span>
              <span v-if="binding.region" class="cell-sub">{{ t('knowledge.ways.region') }} <code>{{ binding.region }}</code></span>
            </span>
          </td>
          <td :data-label="t('knowledge.ways.account')">
            <span class="cell-lines">
              <code v-if="binding.identity" class="fact-value">{{ binding.identity }}</code><NoValue v-else />
              <span v-if="binding.login" class="cell-sub">{{ label('knowledge.ways.login', binding.login) }}</span>
              <span v-for="one in rightsOf(binding.rights ?? '')" :key="one.where ?? one.what" class="cell-sub">
                <template v-if="one.where === null">{{ t('knowledge.ways.rights') }} {{ right(one.what) }}</template>
                <template v-else-if="one.where === 'cluster'">{{ t('knowledge.ways.acrossCluster') }}: {{ right(one.what) }}</template>
                <template v-else><code>{{ one.where }}</code>: {{ right(one.what) }}</template>
              </span>
            </span>
          </td>
          <td :data-label="t('knowledge.ways.lastCheck')">
            <span class="cell-lines">
              <StateBadge v-if="binding.state" group="bindingState" :value="binding.state" :plain="binding.state === 'ok'" />
              <span v-else class="muted">{{ t('knowledge.ways.unchecked') }}</span>
              <span v-if="binding.verified_at" class="cell-sub"><TimeUtc :value="binding.verified_at" minutes /></span>
              <span v-if="meaning(binding.state)" class="cell-sub">{{ meaning(binding.state) }}</span>
              <span v-if="entry.conflict" class="badge badge-warning"><AppIcon name="conflict" /><span>{{ t('knowledge.conflict') }}</span></span>
              <span v-if="entry.needs_confirmation" class="badge badge-warning"><AppIcon name="question" /><span>{{ t('knowledge.access.toConfirm') }}</span></span>
              <span v-if="entry.outdated" class="badge"><AppIcon name="minus-circle" /><span>{{ t('knowledge.goneAt', { when: utcTime(entry.outdated.since, false) }) }}</span></span>
            </span>
          </td>
          <td class="col-sources" :data-label="t('knowledge.access.sources')"><AccessSources :entry="entry" /></td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
