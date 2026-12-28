<script setup lang="ts">
// What a drag of a tab shows (tab-drag.ts): the tab's name at the pointer with what letting go does, the line on the strip, and
// the half of the work area the tab would take. For the eye only: the menu of the tab says and does the same by keyboard.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { tabCli, tabIcon, tabTitle } from '../tab-name'
import { tabDrag } from '../tab-drag'
import { allTabs, type StripTab } from '../workspace'
import CliMark from './ui/CliMark.vue'
import Icon from './ui/Icon.vue'

const { t } = useI18n()
const find = (key: number | null): StripTab | undefined => allTabs().find((x) => x.key === key)
const tab = computed(() => find(tabDrag.key))
const says = computed(() => {
  const over = tabDrag.over
  if (over?.on === 'half') return t('split.beside', { name: tabTitle(t, find(over.other)!) })
  if (over?.on !== 'outside') return ''
  return over.stuck ? t(`tabWindow.stuck.${over.stuck}`) : t('tabWindow.toNew')
})
/** At the pointer, but inside the window: outside it nothing of this page can be drawn. */
const at = computed(() => {
  const width = document.documentElement.clientWidth
  const height = document.documentElement.clientHeight
  const x = Math.min(Math.max(tabDrag.x + 12, 8), width - 8)
  const right = x > width - 280
  return { insetBlockStart: `${Math.min(Math.max(tabDrag.y + 16, 8), height - 72)}px`, ...(right ? { right: `${Math.max(8, width - x + 12)}px` } : { left: `${x}px` }) }
})
const px = (box: { x: number; y: number; width: number; height: number }) => ({ left: `${box.x}px`, top: `${box.y}px`, width: `${box.width}px`, height: `${box.height}px` })
</script>

<template>
  <div v-if="tab" aria-hidden="true" class="tab-drag" data-testid="tab-drag" :data-over="tabDrag.over?.on">
    <div v-if="tabDrag.over?.on === 'half'" class="tab-drop-half" data-testid="tab-drop-half" :style="px(tabDrag.over.box)"></div>
    <div v-if="tabDrag.over?.on === 'strip'" class="tab-drop-line" data-testid="tab-drop-line" :style="{ left: `${tabDrag.over.line.x}px`, top: `${tabDrag.over.line.y}px`, height: `${tabDrag.over.line.height}px` }"></div>
    <div class="tab-drag-label" :style="at">
      <span class="tab-drag-name"><CliMark v-if="tabCli(tab)" :cli="tabCli(tab)!" /><Icon v-else :name="tabIcon(tab)" /><span>{{ tabTitle(t, tab) }}</span></span>
      <span v-if="says" class="tab-drag-says">{{ says }}</span>
    </div>
  </div>
</template>
