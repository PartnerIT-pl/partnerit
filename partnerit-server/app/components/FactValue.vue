<script setup lang="ts">
// The value of a fact as the station read it: text, a number, yes or no, or a list of texts.
defineProps<{ value: string | number | boolean | string[] | null }>()
const { t } = useI18n()
</script>

<template>
  <NoValue v-if="value === null || value === ''" />
  <ul v-else-if="Array.isArray(value)" class="plain-list">
    <li v-for="(item, index) in value" :key="index" class="fact-value">{{ item }}</li>
    <li v-if="!value.length"><NoValue /></li>
  </ul>
  <span v-else-if="typeof value === 'boolean'">{{ value ? t('common.yes') : t('common.no') }}</span>
  <span v-else class="fact-value">{{ value }}</span>
</template>
