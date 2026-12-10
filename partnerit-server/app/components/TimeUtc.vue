<script setup lang="ts">
// A time in the one format of the pages (UTC, see app/utils/format.ts). Without a value it says so in words for a
// screen reader and draws a dash, which cannot be mistaken for data.
defineProps<{ value: string | null | undefined; minutes?: boolean; zone?: boolean }>()
</script>

<template>
  <time v-if="utcTime(value)" :datetime="value ?? undefined" class="nowrap">{{ utcTime(value, !minutes) }}<template v-if="zone"> UTC</template></time>
  <NoValue v-else />
</template>
