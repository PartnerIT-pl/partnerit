<script setup lang="ts">
// The ways into the hosts of one system (GET .../systems/<id>/access): one row per access entry, read-only. An entry is one
// way into a host (an SSH daemon, an RDP server, a VNC display, a web panel) as the facts of the key family
// `access.<protocol>[<id>].<field>` give it. The winning value of each field is shown in the row; the sources (the person's
// own entry, the host's configuration, a successful connection, an agent) with their dates and bases open in place, with
// the value that won marked. The marks: values that differ between sources, an entry a collector no longer finds in the
// host's configuration, an entry that rests only on an agent's word or an unconfirmed collector (or only its route does), and one the person retired.
import type { AccessEntry, HostAccess } from '~/utils/api-types'

defineProps<{ hosts: HostAccess[] }>()
const { t, te, n } = useI18n()

/** The protocol as a name; the words of a channel are made for the sentence "Learned over …". */
const protocol = (name: string) => (name === 'web' ? t('knowledge.access.webPage') : te(`knowledge.channel.${name}`) ? t(`knowledge.channel.${name}`) : name)
/** The icon of a source kind, next to its words: a person, the host's own configuration, a connection, an agent's suggestion. */
const KIND_ICON = { person: 'user', configuration: 'device', connection: 'link', agent: 'question' } as const
const kindIcon = (kind: string) => KIND_ICON[kind as keyof typeof KIND_ICON] ?? 'info'
/** Who gave the address; an agent's word that a device passed on for somebody else is not called an agent's. */
const winnerWords = (entry: AccessEntry) =>
  entry.winner === 'agent' && authorOf(entry.sources.find((source) => source.kind === 'agent')?.author ?? '').kind === 'relayed' ? t('knowledge.recordedBy.relayed') : t(`knowledge.access.kind.${entry.winner}`)
/** "Through Kubernetes: service grafana in monitoring, port 3000"; empty without a forward. */
function routeLine(entry: AccessEntry): string {
  const route = accessRoute(entry)
  return route ? t('knowledge.access.route.line', { how: t(`knowledge.access.route.through.${route.kind}`), what: t(`knowledge.access.route.remote.${route.what}`, route.params) }) : ''
}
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
              <span v-else class="repeated">{{ host.machine_name ?? host.host_id }}</span>
            </th>
            <td :data-label="t('knowledge.access.protocol')">
              {{ protocol(entry.protocol) }}
              <span class="cell-sub"><code>{{ entry.id }}</code></span>
            </td>
            <td :data-label="t('knowledge.access.target')">
              <code v-if="accessTarget(entry)" class="fact-value">{{ accessTarget(entry) }}</code>
              <span v-else class="muted">{{ t('knowledge.access.hostAddress') }}</span>
              <span v-if="entry.via" class="cell-sub">{{ t('knowledge.access.via') }} <code>{{ entry.via }}</code></span>
              <span v-if="routeLine(entry)" class="cell-sub" data-access-route>{{ routeLine(entry) }}</span>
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
                <span v-if="entry.winner" class="state-text"><AppIcon :name="kindIcon(entry.winner)" /><span>{{ winnerWords(entry) }}</span></span>
                <span v-if="entry.conflict" class="badge badge-warning" data-access-conflict><AppIcon name="conflict" /><span>{{ t('knowledge.conflict') }}</span></span>
                <span v-if="entry.outdated" class="badge" data-access-outdated><AppIcon name="minus-circle" /><span>{{ t('knowledge.access.outdated', { when: utcTime(entry.outdated.since, false) }) }}</span></span>
                <span v-if="entry.needs_confirmation" class="badge badge-warning" data-access-confirm><AppIcon name="question" /><span>{{ waitsFor(entry) === 'route' ? t('knowledge.access.routeToConfirm') : t('knowledge.access.toConfirm') }}</span></span>
                <span v-if="entry.retired" class="badge" data-access-retired><AppIcon name="ban" /><span>{{ t('knowledge.access.retired') }}</span></span>
                <span v-if="entry.last_used" class="cell-sub">{{ t('knowledge.access.lastUsed') }} <TimeUtc :value="entry.last_used" minutes /></span>
                <span v-if="entry.reached_from.length" class="cell-sub">{{ t('knowledge.access.reachedFrom') }} {{ entry.reached_from.join(', ') }}</span>
              </span>
            </td>
            <td class="col-sources" :data-label="t('knowledge.access.sources')">
              <AccessSources :entry="entry" />
            </td>
          </tr>
        </template>
      </tbody>
    </table>
  </div>
</template>
