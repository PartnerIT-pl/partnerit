<script setup lang="ts">
// The ways into the hosts of one system (GET .../systems/<id>/access): one row per access entry, read-only. An entry is one
// way into a host (an SSH daemon, an RDP server, a VNC display, a web panel) as the facts of the key family
// `access.<protocol>[<id>].<field>` give it. The winning value of each field is shown in the row; the sources (the person's
// own entry, the host's configuration, a successful connection, an agent) with their dates and bases open in place, with
// the value that won marked. The marks: values that differ between sources, an entry a collector no longer finds in the
// host's configuration, an entry that rests only on an agent's word or an unconfirmed collector, and one the person retired.
import type { AccessEntry, HostAccess } from '~/utils/api-types'

defineProps<{ hosts: HostAccess[] }>()
const { t, te, n } = useI18n()

const protocol = (name: string) => (te(`knowledge.channel.${name}`) ? t(`knowledge.channel.${name}`) : name)
/** A source's value counts as the winner of its field when it is the first one listed for that field. */
/** The icon of a source kind, next to its words: a person, the host's own configuration, a connection, an agent's suggestion. */
const KIND_ICON = { person: 'user', configuration: 'device', connection: 'link', agent: 'question' } as const
const kindIcon = (kind: string) => KIND_ICON[kind as keyof typeof KIND_ICON] ?? 'info'
const winners = (entry: AccessEntry) => new Set(entry.sources.filter((s, i, all) => all.findIndex((o) => o.field === s.field) === i).map((s) => s.fact_id))
</script>

<template>
  <div class="table-wrap">
    <table class="data-table wide">
      <caption>{{ t('knowledge.access.caption', { count: n(hosts.reduce((sum, host) => sum + host.entries.length, 0)) }) }}</caption>
      <thead>
        <tr>
          <th scope="col">{{ t('knowledge.host') }}</th>
          <th scope="col">{{ t('knowledge.access.protocol') }}</th>
          <th scope="col" class="col-main">{{ t('knowledge.access.target') }}</th>
          <th scope="col">{{ t('knowledge.access.about') }}</th>
          <th scope="col">{{ t('knowledge.access.account') }}</th>
          <th scope="col">{{ t('knowledge.access.state') }}</th>
          <th scope="col">{{ t('knowledge.access.sources') }}</th>
        </tr>
      </thead>
      <tbody>
        <template v-for="host in hosts" :key="host.host_id">
          <tr v-for="(entry, index) in host.entries" :key="`${entry.protocol}/${entry.id}`" data-access-entry :data-protocol="entry.protocol">
            <th scope="row" :data-label="t('knowledge.host')">
              <HostRef v-if="index === 0" :id="host.host_id" :name="host.machine_name" :with-id="false" />
              <span v-else class="visually-hidden">{{ host.machine_name ?? host.host_id }}</span>
            </th>
            <td :data-label="t('knowledge.access.protocol')">
              {{ protocol(entry.protocol) }}
              <span class="cell-sub"><code>{{ entry.id }}</code></span>
            </td>
            <td :data-label="t('knowledge.access.target')">
              <code v-if="accessTarget(entry)" class="fact-value">{{ accessTarget(entry) }}</code>
              <span v-else class="muted">{{ t('knowledge.access.hostAddress') }}</span>
              <span v-if="entry.via" class="cell-sub">{{ t('knowledge.access.via') }} <code>{{ entry.via }}</code></span>
              <span v-if="entry.domain" class="cell-sub">{{ t('knowledge.access.domain') }} <code>{{ entry.domain }}</code></span>
            </td>
            <td :data-label="t('knowledge.access.about')">
              <span class="cell-lines">
                <span v-if="entry.product">{{ entry.product }}</span>
                <span v-if="entry.label">{{ entry.label }}</span>
              </span>
              <NoValue v-if="!entry.product && !entry.label" />
            </td>
            <td :data-label="t('knowledge.access.account')">
              <code v-if="entry.account">{{ entry.account }}</code><NoValue v-else />
            </td>
            <td :data-label="t('knowledge.access.state')">
              <span class="cell-lines">
                <span v-if="entry.winner" class="state-text"><AppIcon :name="kindIcon(entry.winner)" /><span>{{ t(`knowledge.access.kind.${entry.winner}`) }}</span></span>
                <span v-if="entry.conflict" class="badge badge-warning" data-access-conflict><AppIcon name="conflict" /><span>{{ t('knowledge.conflict') }}</span></span>
                <span v-if="entry.outdated" class="badge" data-access-outdated><AppIcon name="minus-circle" /><span>{{ t('knowledge.access.outdated', { when: utcTime(entry.outdated.since, false) }) }}</span></span>
                <span v-if="entry.needs_confirmation" class="badge badge-warning" data-access-confirm><AppIcon name="question" /><span>{{ t('knowledge.access.toConfirm') }}</span></span>
                <span v-if="entry.retired" class="badge" data-access-retired><AppIcon name="ban" /><span>{{ t('knowledge.access.retired') }}</span></span>
                <span v-if="entry.last_used" class="cell-sub">{{ t('knowledge.access.lastUsed') }} <TimeUtc :value="entry.last_used" minutes /></span>
                <span v-if="entry.reached_from.length" class="cell-sub">{{ t('knowledge.access.reachedFrom') }} {{ entry.reached_from.join(', ') }}</span>
              </span>
            </td>
            <td :data-label="t('knowledge.access.sources')">
              <details class="disclosure">
                <summary>{{ t('knowledge.access.sourcesCount', { n: n(entry.sources.length) }) }}</summary>
                <ul class="plain-list">
                  <li v-for="source in entry.sources" :key="source.fact_id">
                    <code>{{ source.field }}</code> <FactValue :value="source.value" />
                    <span class="cell-sub">
                      {{ t(`knowledge.access.kind.${source.kind}`) }}<template v-if="source.kind === 'person' || source.kind === 'agent'"> ({{ source.author }})</template>,
                      <TimeUtc :value="source.date" minutes />
                      <template v-if="winners(entry).has(source.fact_id)">, {{ t('knowledge.access.wins') }}</template>
                      <template v-if="source.gone_at">, {{ t('knowledge.access.outdated', { when: utcTime(source.gone_at, false) }) }}</template>
                    </span>
                    <span v-if="source.basis" class="cell-sub"><span class="fact-value">{{ source.basis }}</span></span>
                  </li>
                </ul>
              </details>
            </td>
          </tr>
        </template>
      </tbody>
    </table>
  </div>
</template>
