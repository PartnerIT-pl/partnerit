<script setup lang="ts">
// Why the server holds no content of an uploaded item: the application withheld it (a secret was detected in it, or it
// was too large), or the server's intake refused it because it held something shaped like a secret. The rule that
// refused it is a technical name and is shown as one.
defineProps<{ withheld?: string | null; rejectedRule?: string | null }>()
const { t } = useI18n()
</script>

<template>
  <span v-if="rejectedRule" class="cell-stack">
    <span class="badge badge-danger"><AppIcon name="shield" /><span>{{ t('common.refusedByServer') }}</span></span>
    <span class="cell-sub">{{ t('common.refusedRule') }} <code>{{ rejectedRule }}</code></span>
  </span>
  <span v-else-if="withheld" class="badge badge-warning"><AppIcon name="eye-off" /><span>{{ withheld === 'secret' ? t('common.withheldSecret') : t('common.withheldOversized') }}</span></span>
</template>
