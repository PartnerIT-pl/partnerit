<script setup lang="ts">
// Why a change was not made, shown next to the control that asked for it. The shared live region has already read the
// sentence out (useAction), so this notice is not a live region of its own.
import type { ActionFailure } from '~/composables/useAction'

const props = defineProps<{ failure: ActionFailure | null }>()
const { t } = useI18n()
/** "Its answer:" leads into the server's message only when there is one to show. */
const sentence = computed(() => (props.failure?.kind === 'invalid' && !serverAnswer(props.failure.detail) ? t('action.invalidPlain') : t(`action.${props.failure?.kind ?? 'failed'}`)))
</script>

<template>
  <div v-if="failure" class="notice notice-danger" data-failure>
    <AppIcon name="alert" />
    <p>{{ sentence }}</p>
    <ServerAnswer :message="failure.detail" />
  </div>
</template>
