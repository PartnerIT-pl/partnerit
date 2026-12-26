<script setup lang="ts">
// Why a change was not made, shown next to the control that asked for it. The shared live region has already read the
// sentence out (useAction), so this notice is not a live region of its own. After an error of the server, or without an answer, the
// change may have been made all the same: the notice says so, `hint` says what that means for this change, and the button reads
// what the server holds now (`check`), so that nobody repeats the change blindly.
import type { ActionFailure } from '~/composables/useAction'

const props = defineProps<{ failure: ActionFailure | null; hint?: string }>()
const emit = defineEmits<{ check: [] }>()
const { t } = useI18n()
const { announce } = useAnnounce()
/** "Its answer:" leads into the server's message only when there is one to show. */
const sentence = computed(() => (props.failure?.kind === 'invalid' && !serverAnswer(props.failure.detail) ? t('action.invalidPlain') : t(`action.${props.failure?.kind ?? 'failed'}`)))
const unsure = computed(() => props.failure?.kind === 'unanswered' || props.failure?.kind === 'failed')

/** The notice and its button go away, so the reader is put at the top of the view that is read again. */
function check() {
  document.getElementById('page-title')?.focus()
  announce(t('action.checking'))
  emit('check')
}
</script>

<template>
  <div v-if="failure" class="notice notice-danger" data-failure :data-kind="failure.kind">
    <AppIcon name="alert" />
    <p>{{ sentence }}</p>
    <p v-if="unsure && hint">{{ hint }}</p>
    <p v-if="unsure"><button type="button" class="button" data-action="check" @click="check">{{ t('action.check') }}</button></p>
    <ServerAnswer :refusal="failure.detail" />
  </div>
</template>
