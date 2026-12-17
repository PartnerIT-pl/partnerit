<script setup lang="ts">
// "Manage" at the end of an item's page (KbView.vue): what is set up once or looked up rarely. One disclosure
// (ui-components/accordion: `<details>`, no heading in its summary) named after what it holds, kept open from one item to
// the next (`kb.manage`). Inside, in this order:
//   - for a host (a cluster's and an account's are on their page, with the part that belongs to each), its systems, each with "Take out of"; the hint says that the notes there are kept, hidden while the host
//     is out;
//   - the settings of the collection (KbCollection.vue);
//   - the history: the identifier, who added it and when, when it was seen, and the PartnerIT cores it is reached from
//     (registry `reachable_from`, the newest connection first: a core on this window's list by its name there, the core in
//     use marked, any other by the account and computer it runs under).
// A change of the collection settings that is not saved yet shows in the closed summary, so it is not forgotten.
import { computed, nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { HostRow, ReachRow, SystemRow } from '../kb-api'
import { coreLabel, cores } from '../cores'
import { draftOf, hostEntry, hostRow, isHost, kb, selectTarget, systemRow } from '../kb'
import { kbErrorText, shortId, when } from '../kb-text'
import { hostName, openHostDialog, unassignHost } from '../registry'
import { app } from '../state'
import KbCollection from './KbCollection.vue'
import { systemWords } from '../system-place'
import Icon from './ui/Icon.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ system?: SystemRow; host?: HostRow }>()
const emit = defineEmits<{ /** An item is shown in place of this one. */ shown: [] }>()
const { t, te } = useI18n()
const root = ref<HTMLElement | null>(null)
const busy = ref(false)
const dirty = computed(() => Boolean(kb.selected && draftOf(kb.selected)))

/** The systems of the host, in placement order; one the registry no longer names shows its identifier. */
const systems = computed(() => (props.host?.system_ids ?? []).map((id) => systemRow(id) ?? { id, name: shortId(id), prefix: '' }))

/** The cores the host is reached from: by the name on this window's list when the core is on it (`here`: in use now). */
const reach = computed(() =>
  (props.host?.reachable_from ?? []).map((r: ReachRow) => {
    const linked = app.state?.core?.state === 'linked' ? app.state.core.instance : null
    const row = cores.view?.cores.find((c) => (c.active && linked === r.instance) || c.core?.instance === r.instance)
    return { ...r, where: `${r.account}@${r.host}`, name: row ? coreLabel(t, row) : null, here: linked === r.instance }
  }),
)

function show(id: string): void {
  selectTarget({ kind: 'system', id })
  emit('shown')
}

/** Takes the host out of one system. Its button goes with the placement, so the keyboard moves to the next action. */
async function unassign(h: HostRow, system: { id: string; name: string }): Promise<void> {
  if (busy.value) return
  busy.value = true
  const { placement, problem } = await unassignHost(h.host_id, system.id)
  busy.value = false
  if (problem) kb.status = { tone: 'danger', text: kbErrorText(t, te, problem) }
  else {
    const left = placement?.host.system_ids.length ?? hostRow(h.host_id)?.system_ids.length ?? 0
    const doc = placement?.documents.error ? ` ${t('kb.detail.documentsLater')}` : ''
    kb.status = { tone: 'info', text: t(left ? 'kb.detail.unassigned' : 'kb.detail.unassignedLast', { host: hostName(h), system: system.name }) + doc }
  }
  await nextTick()
  root.value?.querySelector<HTMLElement>('[data-testid="kb-add-system"]')?.focus()
}
</script>

<template>
  <details ref="root" class="kb-manage kb-more-part" :open="kb.manage || undefined" data-testid="kb-manage" @toggle="(e) => e.target === root && (kb.manage = (e.target as HTMLDetailsElement).open)">
    <summary data-testid="kb-manage-summary">
      {{ t(host && isHost(host) ? 'kb.manage.host' : 'kb.manage.system') }}<span v-if="dirty && !kb.manage" class="kb-manage-dirty" data-testid="kb-manage-dirty">{{ ' ' }}{{ t('kb.collection.changed') }}</span>
    </summary>
    <div class="kb-manage-body">
      <section v-if="host && isHost(host)" class="kb-part" aria-labelledby="kb-placements-title" data-testid="kb-placements" :data-count="systems.length">
        <div class="kb-part-head">
          <h4 id="kb-placements-title" class="kb-section-title">{{ t('kb.placements.title') }} <span class="muted">{{ systems.length }}</span></h4>
          <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="kb-add-system" @click="openHostDialog(host)"><Icon name="plus" />{{ t('kb.detail.add') }}</button>
        </div>
        <ul v-if="systems.length" class="kb-placement-list">
          <li v-for="p in systems" :key="p.id" class="kb-placement" data-testid="kb-placement" :data-system="p.id">
            <span class="kb-placement-name">
              <Icon name="layers" />
              <button type="button" class="btn-link" @click="show(p.id)">{{ systemWords(t, p) }}</button>
              <code v-if="p.prefix" class="kb-item-tag">{{ p.prefix }}</code>
            </span>
            <button type="button" class="btn btn-sm" :aria-disabled="busy" aria-describedby="kb-placements-hint" data-testid="kb-unassign" :data-system="p.id" @click="unassign(host, p)">
              {{ t('kb.detail.unassign', { system: p.name }) }}
            </button>
          </li>
        </ul>
        <p v-if="systems.length" id="kb-placements-hint" class="field-hint">{{ t('kb.placements.hint') }}</p>
      </section>

      <section class="kb-part" aria-labelledby="kb-collection-title" data-testid="kb-collection">
        <h4 id="kb-collection-title" class="kb-section-title">{{ t('kb.manage.collection') }}</h4>
        <KbCollection @show-system="show" />
      </section>

      <section class="kb-part" aria-labelledby="kb-history-title" data-testid="kb-history">
        <h4 id="kb-history-title" class="kb-section-title">{{ t('kb.manage.history') }}</h4>
        <dl v-if="system" class="facts">
          <dt>{{ t('registry.system.created') }}</dt>
          <dd>{{ t('registry.system.createdBy', { time: when(system.created_at), user: system.created_by }) }}</dd>
        </dl>
        <dl v-else-if="host" class="facts">
          <dt>{{ t('registry.host.id') }}</dt>
          <dd><code :title="host.host_id">{{ host.short_id || shortId(host.host_id) }}</code></dd>
          <template v-if="host.added_by_agent || host.added_by_person">
            <dt>{{ t('registry.added.term') }}</dt>
            <dd>{{ host.added_by_agent ? t('registry.added.by', { agent: host.added_by_agent.agent, time: when(host.added_by_agent.at), why: host.added_by_agent.why }) : t('registry.added.byPerson', { user: host.added_by_person!.user, time: when(host.added_by_person!.at) }) }}</dd>
          </template>
          <!-- Nobody has seen a host that was only written down. -->
          <template v-if="host.connected !== false">
            <dt>{{ t('registry.host.seen') }}</dt>
            <dd>{{ t('registry.host.seenSpan', { first: when(host.first_seen), last: when(host.last_seen) }) }}</dd>
          </template>
          <template v-if="hostEntry(host.host_id)?.last_collected">
            <dt>{{ t('kb.detail.lastCollected') }}</dt>
            <dd>{{ when(hostEntry(host.host_id)!.last_collected) }}</dd>
          </template>
          <dt class="kb-reach-term">{{ t('kb.reach.title') }}</dt>
          <dd class="kb-reach" data-testid="kb-reach" :data-count="reach.length">
            <span v-if="!reach.length" class="muted">{{ t('kb.reach.none') }}</span>
            <ul v-else class="kb-reach-list">
              <li v-for="r in reach" :key="r.instance" data-testid="kb-reach-core" :data-instance="r.instance" :data-here="r.here || undefined">
                <span class="kb-reach-name">
                  <Icon name="server" />
                  <template v-if="r.name">{{ r.name }} <code class="kb-reach-where">{{ r.where }}</code></template>
                  <code v-else>{{ r.where }}</code>
                  <StatusBadge v-if="r.here" tone="info" data-testid="kb-reach-here">{{ t('kb.reach.here') }}</StatusBadge>
                </span>
                <span class="muted kb-reach-when">{{ t('kb.reach.last', { time: when(r.last_connected) }) }}</span>
              </li>
            </ul>
          </dd>
        </dl>
      </section>
    </div>
  </details>
</template>
