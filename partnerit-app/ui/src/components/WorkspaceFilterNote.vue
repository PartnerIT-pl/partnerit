<script setup lang="ts">
// The line under the workspace filter of a view (WorkspaceFilter.vue), while it narrows: that the workspaces inside are
// included, and what the view leaves out. A view whose filters share one baseline (Issues, Audit) puts it under the whole
// row, so the row stays in line; the others have it under the filter. Its id is the one the filter's field refers to.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { chosen, rowById, type ScopedView } from '../workspace-scope'

const props = defineProps<{ view: ScopedView; outside?: string }>()
const { t } = useI18n()
const current = computed(() => chosen[props.view].value)
const inside = computed(() => (rowById(current.value?.id)?.children ?? 0) > 0)
</script>

<template>
  <p v-if="current && (inside || outside)" :id="`workspace-filter-${view}-note`" class="field-hint workspace-filter-note" data-testid="workspace-filter-note">
    <span v-if="inside">{{ t('workspaces.filter.inside') }}</span>
    <span v-if="outside" data-testid="workspace-outside">{{ inside ? ' ' : '' }}{{ outside }}</span>
  </p>
</template>
