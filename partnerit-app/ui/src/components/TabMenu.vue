<script setup lang="ts">
// The menu of one tab of the strip: the right button, a long press, the Menu key or Shift+F10 on the tab. All of it can
// also be done without it: the menu before the first tab (SplitMenu.vue), dragging the tab, the X, F2 and Delete on it. By the
// keyboard this menu is the only way to another window. Its groups, in this
// order: the name, and the search in its terminal; where the tab is shown (beside another, in another window, its place in the strip); closing it.
import { computed, ref, shallowRef } from 'vue'
import { useI18n } from 'vue-i18n'
import { closeTabByPerson } from '../agent-programs'
import { keysOf } from '../keyboard'
import { inPair } from '../split'
import { tabTitle } from '../tab-name'
import { activate, canPair, companion, focusActiveTerminal, isViewTab, leaveSplit, nameOf, nameTab, naming, canShift, canSearch, paneTab, searchTerminal, shiftTab, showBeside, split, swapPanes, type StripTab } from '../workspace'
import Icon from './ui/Icon.vue'
import PointMenu from './ui/PointMenu.vue'
import TabWindowEntries from './TabWindowEntries.vue'

const { t } = useI18n()
const menu = ref<InstanceType<typeof PointMenu> | null>(null)
const tab = shallowRef<StripTab | null>(null)

const STEPS = [-1, 1] as const
const plain = computed(() => (tab.value && !isViewTab(tab.value) ? tab.value : null))
/** The tab can stand beside another one. */
const able = computed(() => (tab.value && canPair(tab.value) ? tab.value : null))
const paired = computed(() => inPair(split.pair, tab.value?.key ?? null))
/** The two that the entry would show together: the tab worked in keeps its place at the start; on that tab itself, the one
 *  that the shortcut would take. */
const pairing = computed(() => {
  const base = paneTab()
  if (!able.value || !base || paired.value) return null
  const other = base.key === able.value.key ? companion() : able.value
  return other ? { base, other, named: base.key === able.value.key ? other : base } : null
})

/** Opens it for `of` at a point; the keyboard comes back to where it was. */
async function show(of: StripTab, x: number, y: number): Promise<void> {
  menu.value?.close(false)
  tab.value = of
  await menu.value?.show(x, y)
}
/** The menu goes first, so that what the entry opens returns the keyboard to where it was; the entry gets the tab. */
function run(action: (key: number) => void): void {
  const key = tab.value?.key
  menu.value?.close()
  if (key !== undefined) action(key)
}
/** Two together or one alone: the keyboard goes to the pane that is worked in, unless it stays in the strip. */
function arrange(change: (key: number) => void): void {
  run(change)
  requestAnimationFrame(() => {
    if (!document.activeElement?.closest('[role=tablist]')) focusActiveTerminal()
  })
}
function beside(): void {
  const two = pairing.value
  if (two) arrange(() => showBeside(two.other.key, two.base.key))
}
/** The tab comes to the front first; its panel then gives the keyboard to the terminal a frame later, so the search opens after that. */
function search(): void {
  run((key) => {
    activate(key)
    requestAnimationFrame(() => requestAnimationFrame(() => searchTerminal()))
  })
}
defineExpose({ show, isOpen: () => Boolean(menu.value?.isOpen()) })
</script>

<template>
  <PointMenu ref="menu" testid="tab-menu" :label="tab ? t('tabName.menu', { name: tabTitle(t, tab) }) : ''" @closed="tab = null">
    <template v-if="plain">
      <button type="button" class="menu-item" data-menu-item role="menuitem" data-testid="tab-menu-name" @click="run((key) => (naming.key = key))">
        <Icon name="pencil" /><span class="menu-label">{{ t('tabName.entry') }}</span><span class="menu-keys" aria-hidden="true">F2</span>
      </button>
      <button v-if="nameOf(plain)" type="button" class="menu-item" data-menu-item role="menuitem" data-testid="tab-menu-automatic" @click="run((key) => nameTab(key, ''))">
        <Icon name="refresh" /><span class="menu-label">{{ t('tabName.automatic') }}</span>
      </button>
      <button v-if="canSearch(plain)" type="button" class="menu-item" data-menu-item role="menuitem" data-testid="tab-menu-search" @click="search">
        <Icon name="search" /><span class="menu-label">{{ t('contentMenu.search') }}</span><span class="menu-keys" aria-hidden="true">{{ keysOf('search') }}</span>
      </button>
      <hr aria-hidden="true" class="menu-rule" />
    </template>
    <template v-if="able">
      <button v-if="pairing" type="button" class="menu-item" data-menu-item role="menuitem" data-testid="tab-menu-beside" @click="beside">
        <Icon name="columns" /><span class="menu-label">{{ t('split.beside', { name: tabTitle(t, pairing.named) }) }}</span>
      </button>
      <template v-if="paired">
        <button type="button" class="menu-item" data-menu-item role="menuitem" data-testid="tab-menu-swap" @click="arrange((key) => (activate(key), swapPanes()))">
          <Icon name="swap" /><span class="menu-label">{{ t('split.swap') }}</span>
        </button>
        <button type="button" class="menu-item" data-menu-item role="menuitem" data-testid="tab-menu-alone" @click="arrange((key) => leaveSplit(key))">
          <Icon name="single" /><span class="menu-label">{{ t('split.leave') }}</span>
        </button>
      </template>
    </template>
    <TabWindowEntries v-if="plain" :tab="plain" @choose="(then) => run(then)" />
    <!-- What dragging along the strip does, without dragging. -->
    <template v-for="step in STEPS" :key="step">
      <button v-if="tab && canShift(tab.key, step)" type="button" class="menu-item" data-menu-item role="menuitem" :data-testid="step < 0 ? 'tab-menu-left' : 'tab-menu-right'" @click="run((key) => shiftTab(key, step))">
        <Icon :name="step < 0 ? 'arrowLeft' : 'arrowRight'" /><span class="menu-label">{{ t(step < 0 ? 'tabName.left' : 'tabName.right') }}</span>
      </button>
    </template>
    <hr v-if="plain || pairing || paired || (tab && STEPS.some((step) => canShift(tab!.key, step)))" aria-hidden="true" class="menu-rule" />
    <button type="button" class="menu-item" data-menu-item role="menuitem" data-testid="tab-menu-close" @click="run((key) => void closeTabByPerson(key))">
      <Icon name="x" /><span class="menu-label">{{ t('tabName.close') }}</span><span class="menu-keys" aria-hidden="true">{{ keysOf('closeTab') }}</span>
    </button>
  </PointMenu>
</template>
