<script setup lang="ts">
// A feature that the linked core is too old for (`coreSupports` in cores.ts; owner's decision, 2026-12-21: a window and a
// core link when their protocols are compatible, so a core may lack a newer command, job-q38c). One calm line in place
// of the feature: which core, and that an update brings it. The core's update comes with it when the window can start
// one (the same as the core menu of the status bar: a tab with the command, the command to copy, the core wizard, the
// local core's package update or the release page); the local core of a package window is updated with the window, so
// the window's update is offered instead. An update that needs the newest version while it is not known offers "Check for
// updates" and says what the check found. Not a warning: nothing is wrong, the feature is only not there yet.
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { CoreRow } from '../api'
import { namedText } from '../cores'
import { focusHeir } from '../focus-heir'
import { offerOf, openCoreUpdate, openWindowUpdate, refreshCore, restartVersion, updates, windowState } from '../update-state'
import { checkOffered } from '../updates'
import Icon from './ui/Icon.vue'
import UpdateCheckButton from './UpdateCheckButton.vue'

const props = defineProps<{ core: CoreRow }>()
const { t } = useI18n()

watch(
  () => [props.core.id, updates.status?.check] as const,
  ([id], before) => {
    // Also when a check has answered: what the core's update brings, and whether there is one, follows it.
    if (updates.status && (before || !updates.cores[id])) void refreshCore(id)
  },
  { immediate: true },
)
const part = computed(() => updates.cores[props.core.id])
const withWindow = computed(() => part.value?.method === 'with_window')
const text = computed(() => (withWindow.value ? t('cores.tooOld.withWindow') : namedText(t, 'cores.tooOld.text', props.core)))
const action = computed<'core' | 'window' | null>(() => {
  if (offerOf(props.core.id) === 'update') return 'core'
  return withWindow.value && (windowState() === 'outdated' || restartVersion()) ? 'window' : null
})
const check = computed(() => !action.value && part.value !== undefined && checkOffered(updates.status))
/** What the last check found, when it leaves nothing to press but the check again. */
const found = computed(() => {
  const s = updates.status
  if (!check.value || !s) return ''
  if (s.check === 'failed') return t('updates.check.failed')
  return s.check === 'done' ? t('updates.check.current', { version: s.window.version }) : ''
})
const root = ref<HTMLElement | null>(null)
focusHeir(root, () => [action.value, check.value], 'button')
const label = computed(() => {
  if (action.value === 'window' && restartVersion()) return t('updates.restart.window', { version: restartVersion() })
  if (action.value === 'window') return t('updates.failed.updateWindow', { latest: updates.status?.latest })
  if (part.value?.method === 'manual') return t('updates.core.releasePage')
  return t('updates.core.update', { target: part.value?.target ?? updates.status?.latest })
})

function update(): void {
  if (action.value === 'window') void openWindowUpdate()
  else if (part.value) openCoreUpdate(part.value)
}
</script>

<template>
  <div ref="root" class="core-too-old" data-testid="core-too-old" :data-core="core.id">
    <p class="field-hint"><Icon name="info" /><span>{{ text }}</span></p>
    <button
      v-if="action"
      type="button"
      class="btn btn-sm"
      :aria-haspopup="action === 'core' && part?.method === 'manual' ? undefined : 'dialog'"
      data-testid="core-too-old-update"
      @click="update"
    >
      <Icon :name="action === 'core' && part?.method === 'manual' ? 'globe' : 'arrowUp'" />{{ label }}
    </button>
    <UpdateCheckButton v-else-if="check" class="btn-sm" />
    <p v-if="found" class="field-hint" data-testid="core-too-old-found">{{ found }}</p>
  </div>
</template>
