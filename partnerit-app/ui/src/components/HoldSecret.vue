<script setup lang="ts">
// The secret in a held command, for the person who decides: they see the fragment and the possible password before they
// approve. The command above it has a mark in the value's place; the original comes from the core's memory and follows the
// rules of the incident's page (IncidentEvidence.vue): asked for only while it is on the screen, held in this component
// alone, gone when the panel closes, the incident is decided or the core has started again, which is then said.
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useEvidence } from '../incident-evidence'
import { services } from '../services'
import IncidentExcerpt from './IncidentExcerpt.vue'
import Icon from './ui/Icon.vue'

const props = defineProps<{
  incident: string
  core?: string
  /** The person can decide without the original too, which is then said (a message, HoldMessage.vue: nothing else shows what is in it). */
  answerable?: boolean
}>()
const { t, te } = useI18n()
const place = ref<HTMLElement | null>(null)
const { original, gone, answers, recheck } = useEvidence(place, () => ({ id: props.incident, core: props.core, wanted: services.panelOpen }))

// The hold can arrive a moment before its incident is recorded: asked again a few times, and when the incidents change.
const TRIES = 6
let tries = 0
let timer: number | undefined
watch(answers, () => {
  window.clearTimeout(timer)
  if (gone.value === 'failed' && tries++ < TRIES) timer = window.setTimeout(recheck, 500)
})
watch(() => services.incidents.revision, () => recheck())
onBeforeUnmount(() => window.clearTimeout(timer))

const why = computed(() => {
  const o = original.value
  if (o) return !o.value ? t('incidents.excerpt.noPlace') : o.value_cut ? t('incidents.excerpt.valueCut') : ''
  return gone.value ? t(`incidents.gone.${te(`incidents.gone.${gone.value}`) ? gone.value : 'other'}`) : ''
})
</script>

<template>
  <div ref="place" class="hold-secret" data-testid="hold-secret" :data-state="original ? 'original' : 'marked'" :data-gone="gone ?? undefined">
    <p><Icon name="key" /><slot><span>{{ t(original ? 'approvals.secret.shown' : 'approvals.secret.marked') }}</span></slot></p>
    <IncidentExcerpt v-if="original" :text="original.excerpt" :mark="original.value" :first-line="original.first_line" :cut-start="original.cut_start" :cut-end="original.cut_end" :redacted="false" />
    <p v-if="why" class="incident-note" data-testid="hold-secret-note"><Icon name="info" /><span>{{ why }}{{ gone && answerable ? ` ${t('approvals.message.still')}` : '' }}</span></p>
  </div>
</template>
