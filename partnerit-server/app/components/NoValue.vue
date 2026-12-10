<script setup lang="ts">
// The place of a value that does not exist or was not uploaded: a dash for the eye, words for a screen reader. Never a
// made-up value.
defineProps<{ text?: string }>()
const { t } = useI18n()
</script>

<template>
  <span class="muted"><span aria-hidden="true">–</span><span class="visually-hidden">{{ text ?? t('common.none') }}</span></span>
</template>
