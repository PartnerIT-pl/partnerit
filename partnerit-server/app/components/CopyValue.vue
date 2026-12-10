<script setup lang="ts">
// An identifier or a hash with a button that copies it. The whole value is always in the page (it can be selected and
// found); `short` shows one line with an ellipsis where a table has no room, and the button still copies all of it.
// `what` names the value for the button's label ("Copy the device identifier"). The slot replaces how the value is
// written (a key in groups of four); the button always copies `value`.
const props = defineProps<{ value: string; what: string; short?: boolean; width?: string }>()
const { t } = useI18n()
const { status, copy } = useCopy()
</script>

<template>
  <span class="copy" :class="{ 'copy-short': short }" :style="width ? { '--copy-width': width } : undefined">
    <code class="copy-value"><slot>{{ value }}</slot></code>
    <button type="button" class="copy-button" :aria-label="t('copy.label', { what })" @click="copy(props.value)"><AppIcon name="copy" /></button>
    <span v-if="status" class="copy-status" aria-hidden="true">{{ status }}</span>
  </span>
</template>
