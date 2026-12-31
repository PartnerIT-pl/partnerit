<script setup lang="ts">
// What a description says in a few lines, above its groups (KbDescription.vue): for one host the system, the processors and
// the memory, the fullest file system, the ports other hosts can reach, what runs, the updates that wait; for a cluster or an
// account what they hold; for a system the same as a table, one host in each row, so the odd one shows. Only from the facts
// that are there: a line nobody read is left out, and nothing is worked out that no collector said.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { HostFacts } from '../kb-api'
import { incompleteRuns, lastRun, overviewOf, type HostOverview } from '../kb-facts'
import { when } from '../kb-text'
import { keyParts } from '../kb-fact-text'
import { decimal } from '../datetime'
import { formatSize } from '../text'
import KbPercent from './KbPercent.vue'
import Icon from './ui/Icon.vue'
import { nameOf, useFacts } from './kb-facts-context'

const props = defineProps<{ hosts: HostFacts[] }>()
const { t } = useI18n()
const facts = useFacts()

const rows = computed(() => props.hosts.map((h) => ({ h, o: overviewOf(h), at: lastRun([h]), incomplete: incompleteRuns([h]), conflicts: h.agent.filter((f) => f.conflict).length })))
const one = computed(() => rows.value[0]!)

/** The ports other hosts can reach: the first few by name, the rest as a number. */
const PORTS = 8
function ports(o: HostOverview): string {
  const open = o.ports?.open ?? []
  if (!open.length) return t('kb.fact.overview.noOpen')
  return [open.slice(0, PORTS).join(', '), open.length > PORTS ? t('kb.fact.overview.more', { n: open.length - PORTS }) : ''].filter(Boolean).join(' ')
}
const join = (...parts: (string | null | false)[]) => parts.filter(Boolean).join(', ')

/** A name longer than this breaks at its dots; a shorter one stays on one line. */
const LONG_NAME = 32

/** The lines of one host, those that say something. */
const lines = computed(() => {
  const o = one.value.o
  const list: { id: string; parts: string[] }[] = []
  const add = (id: string, ...parts: (string | null | false)[]) => {
    const said = parts.filter((p): p is string => Boolean(p))
    if (said.length) list.push({ id, parts: said })
  }
  if (o.cluster) {
    add('cluster', o.cluster.distribution, o.cluster.version)
    add('inside', o.cluster.namespaces > 0 && t('kb.fact.overview.namespaces', { n: decimal(o.cluster.namespaces, 0) }), o.cluster.workloads > 0 && t('kb.fact.overview.workloads', { n: decimal(o.cluster.workloads, 0) }))
  }
  if (o.cloud) {
    add('account', o.cloud.alias, o.cloud.account)
    if (o.cloud.resources) add('inside', t('kb.fact.overview.resources', { n: decimal(o.cloud.resources, 0) }), t('kb.fact.overview.regions', { n: o.cloud.regions }))
  }
  if (o.os) add('system', o.os, o.kernel !== o.os && o.kernel, o.arch)
  add('power', o.processors !== null && t('kb.fact.overview.processors', { n: o.processors }), o.memory !== null && t('kb.fact.overview.memory', { size: formatSize(o.memory) }))
  add('ports', o.ports && ports(o))
  add('running', o.servicesRunning !== null && t('kb.fact.overview.services', { n: o.servicesRunning }), o.containers !== null && t('kb.fact.overview.containers', { n: o.containers.running, all: o.containers.all }))
  if (o.updates) add('updates', decimal(o.updates.count, 0), o.updates.sure ? null : t('kb.fact.unsure'))
  return list
})
</script>

<template>
  <dl v-if="!facts.system" class="overview" data-testid="kb-overview">
    <div v-for="l in lines" :key="l.id" class="overview-line" :data-line="l.id">
      <dt>{{ t(`kb.fact.overview.line.${l.id}`) }}</dt>
      <dd><template v-for="(p, i) in l.parts" :key="i"><span class="overview-part">{{ p }}{{ i < l.parts.length - 1 ? ',' : '' }}</span>{{ ' ' }}</template></dd>
    </div>
    <div v-if="one.o.disk" class="overview-line" data-line="disk">
      <dt>{{ t('kb.fact.overview.line.disk') }}</dt>
      <dd><KbPercent :percent="one.o.disk.percent" :of="one.o.disk.mount" /></dd>
    </div>
  </dl>
  <div v-else class="fact-table-box">
    <table class="fact-table overview-hosts" data-testid="kb-overview">
      <thead>
        <tr>
          <th scope="col">{{ t('kb.fact.overview.host') }}</th>
          <th scope="col">{{ t('kb.fact.overview.line.system') }}</th>
          <th scope="col">{{ t('kb.fact.overview.line.power') }}</th>
          <th scope="col">{{ t('kb.fact.overview.line.disk') }}</th>
          <th scope="col">{{ t('kb.fact.overview.line.read') }}</th>
          <th scope="col">{{ t('kb.fact.overview.line.conflicts') }}</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="r in rows" :key="r.h.host_id" data-testid="kb-overview-host" :data-id="r.h.host_id">
          <th v-if="nameOf(r.h).length <= LONG_NAME" scope="row" class="overview-whole">{{ nameOf(r.h) }}</th>
          <th v-else scope="row"><template v-for="(p, i) in keyParts(nameOf(r.h))" :key="i">{{ p }}<wbr /></template></th>
          <td :data-label="t('kb.fact.overview.line.system')">{{ r.o.cluster ? join(r.o.cluster.distribution, r.o.cluster.version) : r.o.cloud ? join(r.o.cloud.alias, r.o.cloud.account) : r.o.os }}</td>
          <td class="overview-whole" :data-label="t('kb.fact.overview.line.power')"><template v-if="r.o.processors !== null || r.o.memory !== null">{{ join(r.o.processors !== null && t('kb.fact.overview.processors', { n: r.o.processors }), r.o.memory !== null && formatSize(r.o.memory)) }}</template></td>
          <td :data-label="t('kb.fact.overview.line.disk')"><KbPercent v-if="r.o.disk" :percent="r.o.disk.percent" :of="r.o.disk.mount" /></td>
          <td class="overview-whole" :data-label="t('kb.fact.overview.line.read')"><template v-if="r.at">{{ when(r.at) }}</template><template v-else-if="!r.h.collected.length">{{ t('kb.fact.never') }}</template><span v-if="r.incomplete" class="fact-note fact-warning"><Icon name="alert" />{{ t('kb.fact.incomplete') }}</span></td>
          <td :data-label="t('kb.fact.overview.line.conflicts')"><span v-if="r.conflicts" class="fact-note fact-warning"><Icon name="alert" />{{ r.conflicts }}</span></td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
