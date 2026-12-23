<script setup lang="ts">
// The systems a cluster or an account belongs to, each with the part that is theirs and its production mark (its page,
// KbView.vue). The part is changed, and the record taken out of a system, from the row's menu; `targetsApi.unplace` does
// it, never the command for hosts. A production mark that a name suggested has no effect: it is shown as a question with
// both answers, and only the person's answer counts.
import { computed, nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError } from '../api'
import { kb, selectTarget } from '../kb'
import { openKbDialog } from '../kb-dialogs'
import { kbErrorText } from '../kb-text'
import { scopeText, scopeWord, setProduction, unplaceTarget } from '../targets'
import type { PlacementView, TargetRow } from '../targets-api'
import Icon from './ui/Icon.vue'
import RowMenu, { type RowAction } from './ui/RowMenu.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ target: TargetRow }>()
const emit = defineEmits<{ /** An item is shown in place of this one. */ shown: [] }>()
const { t, te } = useI18n()
const root = ref<HTMLElement | null>(null)
/** What the record is called: a cluster, an account, a subscription or a project. */
const word = computed(() => scopeWord(props.target.kind, props.target.provider))

function show(id: string): void {
  selectTarget({ kind: 'system', id })
  emit('shown')
}

async function run(work: () => Promise<unknown>, done: string): Promise<void> {
  try {
    await work()
    kb.status = { tone: 'info', text: done }
  } catch (e) {
    kb.status = { tone: 'danger', text: kbErrorText(t, te, asApiError(e)) }
  }
  // What was pressed may be gone: the keyboard stays in this part.
  await nextTick()
  if (document.activeElement === document.body) root.value?.querySelector<HTMLElement>('[data-testid="target-place"]')?.focus()
}
const mark = (p: PlacementView, on: boolean) =>
  run(() => setProduction(props.target.record_id, p.system.id, on), t(on ? 'targets.production.onIn' : 'targets.production.offIn', { name: props.target.label, system: p.system.name }))

const actionsOf = (p: PlacementView): RowAction[] => [
  { label: t('targets.place.change'), icon: 'sliders', testid: 'target-scope-change', dialog: true, run: () => openKbDialog({ kind: 'target-place', target: props.target, placement: p }) },
  // The mark of the whole record covers its parts: there is nothing to say about one of them.
  ...(props.target.production === 'confirmed' || p.production === 'suggested'
    ? []
    : [{ label: t(p.production === 'confirmed' ? 'targets.production.remove' : 'targets.production.mark'), icon: 'check' as const, testid: 'target-placement-production', run: () => void mark(p, p.production !== 'confirmed') }]),
  {
    label: t('kb.detail.unassign', { system: p.system.name }), icon: 'x', testid: 'target-unplace', apart: true,
    run: () => void run(() => unplaceTarget(props.target.record_id, p.system.id), t('targets.place.out', { name: props.target.label, system: p.system.name })),
  },
]
</script>

<template>
  <section ref="root" class="kb-part" aria-labelledby="target-systems-title" data-testid="target-systems" :data-count="target.systems.length">
    <div class="kb-part-head">
      <h4 id="target-systems-title" class="kb-section-title">{{ t(`targets.place.title${word}`) }} <span class="muted">{{ target.systems.length }}</span></h4>
      <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="target-place" @click="openKbDialog({ kind: 'target-place', target, placement: null })"><Icon name="plus" />{{ t('kb.detail.add') }}</button>
    </div>
    <p v-if="!target.systems.length" class="field-hint" data-testid="target-systems-none">{{ t(`targets.place.none${word}`) }}</p>
    <ul v-else class="kb-placement-list">
      <li v-for="p in target.systems" :key="p.system.id" class="access-entry" data-testid="target-placement" :data-system="p.system.id" :data-whole="p.whole" :data-production="p.production ?? undefined">
        <div class="access-main">
          <p class="access-line">
            <Icon name="layers" />
            <button type="button" class="btn-link" @click="show(p.system.id)">{{ p.system.name }}</button>
            <span class="target-scope" data-testid="target-scope">{{ scopeText(t, target.kind, p, target.provider) }}</span>
            <StatusBadge v-if="p.counts_as_production" data-testid="target-production">{{ t('targets.production.badge') }}</StatusBadge>
          </p>
          <div v-if="p.production === 'suggested' && !p.counts_as_production" class="target-suggestion" data-testid="target-placement-suggested">
            <span>{{ t('targets.production.suggestedIn', { system: p.system.name }) }}</span>
            <span class="actions">
              <button type="button" class="btn btn-sm" data-testid="target-placement-confirm" @click="mark(p, true)">{{ t('targets.production.confirm') }}</button>
              <button type="button" class="btn btn-sm" data-testid="target-placement-deny" @click="mark(p, false)">{{ t('targets.production.deny') }}</button>
            </span>
          </div>
        </div>
        <div class="actions access-actions"><RowMenu :of="p.system.name" :actions="actionsOf(p)" testid="target-placement-menu" /></div>
      </li>
    </ul>
  </section>
</template>
