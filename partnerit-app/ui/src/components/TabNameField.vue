<script setup lang="ts">
// The name of a tab, changed on the tab itself. The field lies over the tab's name but outside the tablist, which may
// hold only tabs, and is wider than a narrow tab. The tab's icon stands in it, so it says whose name it is also where it
// has to begin over the tab before. It starts with the present name selected;
// Enter or a click elsewhere keeps what is written, Escape does not. Emptied, it shows the automatic name, which the tab
// then takes back. The keyboard returns to where it was.
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { TAB_NAME_MAX, typedTabName } from '../session-title'
import { automaticTitle, tabCli, tabIcon, tabTitle } from '../tab-name'
import { focusActiveTerminal, nameTab, naming, type AnyTab } from '../workspace'
import CliMark from './ui/CliMark.vue'
import Icon from './ui/Icon.vue'

const props = defineProps<{ tab: AnyTab }>()
const { t } = useI18n()
const field = ref<HTMLInputElement | null>(null)
const box = ref<HTMLElement | null>(null)
const before = tabTitle(t, props.tab)
const automatic = automaticTitle(t, props.tab)
const name = ref(before)
const from = document.activeElement as HTMLElement | null
let done = false

function place(): void {
  const tab = document.getElementById(`tabbtn-${props.tab.key}`)?.closest('.tab')
  if (!box.value || !tab) return
  const at = tab.getBoundingClientRect()
  // Over the strip and the empty bar after it: the list of tabs and the tools beside it stay free.
  const strip = tab.closest('[role=tablist]')!.getBoundingClientRect()
  const beside = [...document.querySelectorAll('.topbar .tab-list, .topbar .toolbar')].map((x) => x.getBoundingClientRect().left).filter((x) => x >= strip.right - 1)
  const limit = Math.min(document.documentElement.clientWidth, ...beside)
  const rem = parseFloat(getComputedStyle(document.documentElement).fontSize)
  const width = Math.min(Math.max(at.width, 14 * rem), limit - strip.left)
  Object.assign(box.value.style, { width: `${width}px`, left: `${Math.max(strip.left, Math.min(at.left, limit - width))}px`, top: `${at.top}px`, height: `${at.height}px` })
}

function end(keep: boolean, back: boolean): void {
  if (done) return
  done = true
  const typed = keep ? typedTabName(name.value, before, automatic) : null
  if (typed !== null) nameTab(props.tab.key, typed)
  // The keyboard first: a field that leaves the page with it would drop it.
  if (back) {
    if (from?.isConnected && from !== document.body) from.focus()
    else focusActiveTerminal()
  }
  if (naming.key === props.tab.key) naming.key = null
}
function onKey(e: KeyboardEvent): void {
  if (e.isComposing) return
  if (e.key === 'Enter' || e.key === 'Escape') {
    e.preventDefault()
    e.stopPropagation()
    end(e.key === 'Enter', true)
  }
}
/** The whole window lost the keyboard, not the field: it is still being written. */
const onBlur = () => document.activeElement !== field.value && end(true, false)
const outside = (e: Event) => !box.value?.contains(e.target as Node) && end(true, false)

onMounted(() => {
  document.getElementById(`tabbtn-${props.tab.key}`)?.closest('.tab')?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
  place()
  field.value?.focus()
  // Backward, and scrolled back: a name longer than the field shows its beginning.
  field.value?.setSelectionRange(0, name.value.length, 'backward')
  requestAnimationFrame(() => field.value && (field.value.scrollLeft = 0))
  window.addEventListener('resize', place)
  window.addEventListener('scroll', place, true)
  document.addEventListener('pointerdown', outside, true)
})
onBeforeUnmount(() => {
  done = true
  window.removeEventListener('resize', place)
  window.removeEventListener('scroll', place, true)
  document.removeEventListener('pointerdown', outside, true)
})
</script>

<template>
  <div ref="box" class="tab-name-field">
    <CliMark v-if="tabCli(tab)" :cli="tabCli(tab)!" />
    <Icon v-else :name="tabIcon(tab)" />
    <input
      ref="field"
      v-model="name"
      class="tab-name-input"
      type="text"
      name="tab-name"
      :maxlength="TAB_NAME_MAX"
      :placeholder="automatic"
      :aria-label="t('tabName.label')"
      aria-describedby="tab-name-hint"
      autocomplete="off"
      spellcheck="false"
      data-testid="tab-name-field"
      @keydown="onKey"
      @blur="onBlur"
    />
  </div>
  <span id="tab-name-hint" class="visually-hidden">{{ t('tabName.hint', { name: automatic }) }}</span>
</template>
