<script setup lang="ts">
// The workspace filter of a view that lists systems and what belongs to them (Systems, Issues, Audit, Incidents): one
// workspace with the workspaces inside it, or all of them. Each view has its own (workspace-scope.ts), and the filter stands
// among the view's other filters, so it is clear what it narrows. Without workspaces it is not there at all.
//
// A native list, as the other filters of these views: arrow keys, typing a name and the system's own list work as usual.
// While it narrows, the field has the look of a filter in effect, and the line under it says what else the person should
// know: that the workspaces inside are included, and what the view leaves out.
//   `inline`: the label beside the field, for a view whose filters stand on one line (Systems, Incidents).
//   `apart`: the view puts the line (WorkspaceFilterNote.vue) under its whole row of filters (Issues, Audit, whose fields
//   share one baseline).
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { choose, chosen, hasWorkspaces, rowById, type ScopedView } from '../workspace-scope'
import WorkspaceFilterNote from './WorkspaceFilterNote.vue'
import WorkspaceSelect from './WorkspaceSelect.vue'

const props = defineProps<{
  view: ScopedView
  /** What the view leaves out while it is narrowed, in words. */
  outside?: string
  inline?: boolean
  apart?: boolean
}>()
const { t } = useI18n()
const id = computed(() => `workspace-filter-${props.view}`)
const current = computed(() => chosen[props.view].value)
const value = computed<string>({
  get: () => current.value?.id ?? '',
  // The list says its new value itself, and the view its new count: nothing more is announced, also because a closed list
  // changes with each arrow key on some systems.
  set: (v) => choose(props.view, v || null),
})
const inside = computed(() => (rowById(current.value?.id)?.children ?? 0) > 0)
const noted = computed(() => Boolean(current.value && (inside.value || props.outside)))
</script>

<template>
  <div
    v-if="hasWorkspaces()"
    class="field workspace-filter"
    :class="{ 'workspace-filter-inline': inline }"
    data-testid="workspace-filter"
    :data-view="view"
    :data-workspace="current?.id ?? 'all'"
  >
    <!-- Label and field stay together when a row of filters wraps. -->
    <span class="workspace-filter-pair">
      <label :for="id">{{ t('workspaces.filter.label') }}</label>
      <WorkspaceSelect :id="id" v-model="value" :none="t('workspaces.filter.all')" :describedby="noted ? `${id}-note` : undefined" :data-set="Boolean(current)" :testid="id" />
    </span>
    <WorkspaceFilterNote v-if="!apart" :view="view" :outside="outside" />
  </div>
</template>
