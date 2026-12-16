<script setup lang="ts">
// The line under the head of a view that the switch of workspaces narrows: to what, what is left out when the view knows
// it, and the way back to everything. It is there only while something is narrowed.
import { useI18n } from 'vue-i18n'
import { announce } from '../notify'
import { choose, chosen, pathText, rowById } from '../workspace-scope'
import Icon from './ui/Icon.vue'

defineProps<{ /** What the view leaves out, in words. */ outside?: string }>()
const { t } = useI18n()
function showAll(e: Event): void {
  // The line goes away with its button: the keyboard goes on from the view's heading.
  const heading = (e.target as HTMLElement).closest('.main-view')?.querySelector<HTMLElement>('h2')
  choose(null)
  announce(t('workspaces.switch.off'))
  heading?.focus()
}
</script>

<template>
  <p v-if="chosen" class="workspace-line" data-testid="workspace-line" :data-workspace="chosen.id">
    <Icon name="workspace" />
    <span>
      <i18n-t :keypath="(rowById(chosen.id)?.children ?? 0) > 0 ? 'workspaces.line.withInside' : 'workspaces.line.only'" tag="span" scope="global">
        <template #name><strong>{{ pathText(chosen) }}</strong></template>
      </i18n-t>
      <span v-if="outside" class="muted" data-testid="workspace-outside">{{ ' ' }}{{ outside }}</span>
    </span>
    <button type="button" class="btn btn-sm" data-testid="workspace-show-all" @click="showAll">{{ t('workspaces.line.showAll') }}</button>
  </p>
</template>
