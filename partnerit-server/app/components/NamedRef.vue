<script setup lang="ts">
// A user or a device of a row: its name; when the account or the device was removed since, its identifier and a note.
import type { Named } from '~/utils/api-types'

defineProps<{ value: Named | null | undefined; what: string }>()
const { t } = useI18n()
</script>

<template>
  <NoValue v-if="!value" />
  <span v-else-if="value.name" class="ref-name">{{ value.name }}</span>
  <span v-else><CopyValue :value="value.id" :what="what" short /> <span class="muted">{{ t('common.removed') }}</span></span>
</template>
