<script setup lang="ts">
// Why a change was not made, shown next to the control that asked for it. The shared live region has already read the
// sentence out (useAction), so this notice is not a live region of its own.
import type { ActionFailure } from '~/composables/useAction'

defineProps<{ failure: ActionFailure | null }>()
const { t } = useI18n()
</script>

<template>
  <div v-if="failure" class="notice notice-danger" data-failure>
    <AppIcon name="alert" />
    <p>{{ t(`action.${failure.kind}`) }}</p>
    <p v-if="failure.detail" class="server-answer" lang="en">{{ failure.detail }}</p>
  </div>
</template>
