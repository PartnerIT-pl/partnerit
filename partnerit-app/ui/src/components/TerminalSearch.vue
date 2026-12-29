<script setup lang="ts">
// The search bar of one terminal (terminal-search.ts), over the corner of its pane. It lies over the terminal and takes no
// rows from it: a program that is told of a new size draws its screen again, some of them into the history that is searched.
// Up is earlier in the output, as in other terminals, so Enter goes up from the newest match. No key typed here reaches the
// terminal, and the bar's own Escape is the only one that closes it: in the terminal Escape is the program's.
import { nextTick, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { announce } from '../notify'
import { MOST } from '../terminal-search'
import type { TerminalSession } from '../terminal-session'
import Icon from './ui/Icon.vue'

const props = defineProps<{ session: TerminalSession; /** A question lies over the top of the terminal. */ low: boolean }>()
const { t } = useI18n()
const search = props.session.search
const state = search.state
const bar = ref<HTMLElement | null>(null)
const field = ref<HTMLInputElement | null>(null)
const note = useId()

function count(): string {
  if (!state.text) return ''
  if (!state.total) return t('termSearch.none')
  if (state.total > MOST) return t('termSearch.over', { n: MOST })
  return state.at ? t('termSearch.count', { at: state.at, total: state.total }) : t('termSearch.total', { total: state.total })
}

/** The person's own step: the match comes out from under the bar, and the count is said. Output changes it in silence. */
let said: number | undefined
async function after(): Promise<void> {
  await nextTick()
  search.uncover(() => bar.value?.getBoundingClientRect())
  window.clearTimeout(said)
  // Once per pause in the typing.
  said = window.setTimeout(() => state.open && state.text && announce(count()), 400)
}
function step(where: 'earlier' | 'later'): void {
  search.find(where)
  void after()
}
function typed(e: Event): void {
  search.look((e.target as HTMLInputElement).value)
  void after()
}
function matchCase(): void {
  search.setMatchCase(!state.matchCase)
  void after()
}
function close(): void {
  search.close()
  props.session.focus()
}
function key(e: KeyboardEvent): void {
  if (e.isComposing) return
  if (e.key === 'Escape') close()
  else if (e.key === 'Enter' && e.target === field.value) step(e.shiftKey ? 'later' : 'earlier')
  else return
  e.preventDefault()
  e.stopPropagation()
}

// Notifications come at the bottom of the window as well: they stand above the bar when it is there.
let shell: HTMLElement | null = null
function foot(): void {
  const low = [...(shell?.querySelectorAll<HTMLElement>('.term-search.low') ?? [])]
  shell?.style.setProperty('--search-foot', `${Math.max(0, ...low.map((b) => b.offsetHeight))}px`)
}
let sizes: ResizeObserver | null = null
watch(() => props.low || state.low, foot, { flush: 'post' })

onMounted(() => {
  shell = bar.value?.closest<HTMLElement>('.shell') ?? null
  if (typeof ResizeObserver === 'function') (sizes = new ResizeObserver(foot)).observe(bar.value!)
  foot()
  search.field = () => field.value
  field.value?.focus()
  field.value?.select()
  if (state.text) void after()
})
onBeforeUnmount(() => {
  search.field = null
  sizes?.disconnect()
  void nextTick(foot)
  window.clearTimeout(said)
})
// The program has given the screen back, or taken it: other text is searched.
watch(() => state.screenOnly, () => state.text && search.look(state.text))
</script>

<template>
  <div ref="bar" class="term-search" :class="{ low: low || state.low }" role="search" :aria-label="t('termSearch.label')" data-testid="term-search" @mousedown.stop @keydown="key">
    <div class="term-search-row">
      <Icon name="search" />
      <input
        ref="field"
        :value="state.text"
        type="text"
        class="input"
        :aria-label="t('termSearch.field')"
        :placeholder="t('termSearch.field')"
        :aria-describedby="state.screenOnly ? note : undefined"
        autocomplete="off"
        autocapitalize="off"
        spellcheck="false"
        enterkeyhint="search"
        data-testid="term-search-field"
        @input="typed"
      />
      <button v-tip="t('termSearch.matchCase')" type="button" class="btn btn-quiet btn-icon term-search-case" :aria-label="t('termSearch.matchCase')" :aria-pressed="state.matchCase" data-testid="term-search-case" @click="matchCase()">Aa</button>
    </div>
    <div class="term-search-row">
      <span class="term-search-count muted" data-testid="term-search-count">{{ count() }}</span>
      <button v-tip="t('termSearch.earlier')" type="button" class="btn btn-quiet btn-icon" :aria-label="t('termSearch.earlier')" :aria-disabled="!state.total" data-testid="term-search-earlier" @click="step('earlier')"><Icon name="arrowUp" /></button>
      <button v-tip="t('termSearch.later')" type="button" class="btn btn-quiet btn-icon" :aria-label="t('termSearch.later')" :aria-disabled="!state.total" data-testid="term-search-later" @click="step('later')"><Icon name="arrowDown" /></button>
      <button v-tip="t('termSearch.close')" type="button" class="btn btn-quiet btn-icon" :aria-label="t('termSearch.close')" data-testid="term-search-close" @click="close()"><Icon name="x" /></button>
    </div>
    <p v-if="state.screenOnly" :id="note" class="term-search-note" data-testid="term-search-screen">{{ t('termSearch.screenOnly') }}</p>
  </div>
</template>
