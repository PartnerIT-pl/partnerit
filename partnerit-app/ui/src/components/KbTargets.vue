<script setup lang="ts">
// The Kubernetes clusters and cloud accounts of the shown system, in its page (KbView.vue) beside its hosts: each with the
// part of it that belongs to the system, its production mark, the state of the login at the last check and when that was.
// Nothing is contacted to show it. The button links a context or a profile, or puts in this system what is linked
// already (TargetLink.vue). A system without any, on a core that has no kubectl or AWS files, does not show the part.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { selectTarget } from '../kb'
import type { HostRow, SystemRow } from '../kb-api'
import { openKbDialog } from '../kb-dialogs'
import { kbErrorText, when } from '../kb-text'
import { hostName } from '../registry'
import { kindText, linkable, placementIn, scopeText, targetIcon, targetRow, targets, WAY_ICON, WAY_TONE } from '../targets'
import type { TargetRow, Way } from '../targets-api'
import Icon from './ui/Icon.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ system: SystemRow; rows: HostRow[] }>()
const emit = defineEmits<{ /** An item is shown in place of this one. */ shown: [] }>()
const { t, te } = useI18n()

/** The way that says how the record stands now: one that works, else the first that needs something. */
const best = (row: TargetRow): Way | undefined => row.ways.find((w) => w.meaning === 'usable') ?? row.ways.find((w) => w.meaning !== 'not_checked') ?? row.ways[0]
const listed = computed(() =>
  props.rows.map((h) => {
    const row = targetRow(h.host_id)
    const place = placementIn(row, props.system.id)
    return { host: h, row, place, way: row && best(row) }
  }),
)

function show(h: HostRow): void {
  selectTarget({ kind: 'host', id: h.host_id }, undefined, props.system.id)
  emit('shown')
}
</script>

<template>
  <section v-if="rows.length || linkable()" class="kb-part" aria-labelledby="kb-targets-title" data-testid="kb-targets" :data-count="rows.length">
    <div class="kb-part-head">
      <h4 id="kb-targets-title" class="kb-section-title">{{ t('targets.list.title') }} <span class="muted">{{ rows.length }}</span></h4>
      <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="kb-target-add" @click="openKbDialog({ kind: 'target-link', system, context: null })"><Icon name="plus" />{{ t('targets.list.add') }}</button>
    </div>
    <p v-if="targets.problem" class="message" data-tone="danger" data-testid="kb-targets-problem"><Icon name="alert" /><span>{{ t('targets.list.problem', { reason: kbErrorText(t, te, targets.problem) }) }}</span></p>
    <p v-if="!rows.length" class="field-hint" data-testid="kb-targets-none">{{ t('targets.list.none') }}</p>
    <ul v-else class="kb-placement-list">
      <li v-for="l in listed" :key="l.host.host_id" class="access-entry" data-testid="kb-target" :data-id="l.host.host_id" :data-kind="l.host.kind" :data-meaning="l.way?.meaning">
        <div class="access-main">
          <p class="access-line">
            <Icon :name="targetIcon(l.host.kind)" />
            <button type="button" class="btn-link" data-testid="kb-target-link" @click="show(l.host)">{{ l.row?.label ?? hostName(l.host) }}</button>
            <span v-if="l.row && l.place" class="target-scope" data-testid="kb-target-scope">{{ scopeText(t, l.row.kind, l.place, l.row.provider) }}</span>
            <StatusBadge v-if="l.place?.counts_as_production" data-testid="kb-target-production">{{ t('targets.production.badge') }}</StatusBadge>
          </p>
          <p v-if="l.row" class="access-meta">
            <span data-testid="kb-target-kind" :data-provider="l.row.provider ?? undefined">{{ kindText(t, l.row.kind, l.row.provider) }}</span>
            <span v-if="l.way?.verified_at">{{ t('targets.way.checked', { time: when(l.way.verified_at) }) }}</span>
            <span v-if="!l.row.ways.length">{{ t(l.row.other_cores.length ? 'targets.list.elsewhere' : 'targets.list.noWay') }}</span>
          </p>
        </div>
        <StatusBadge v-if="l.way" :tone="WAY_TONE[l.way.meaning]" :icon="WAY_ICON[l.way.meaning]" data-testid="kb-target-state">{{ t(`targets.way.state.${l.way.meaning}`) }}</StatusBadge>
      </li>
    </ul>
  </section>
</template>
