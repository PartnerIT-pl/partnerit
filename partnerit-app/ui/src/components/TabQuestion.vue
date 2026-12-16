<script setup lang="ts">
// A question of `ssh` or `su` on the tab of the session that caused it (ssh-questions.ts): a non-modal dialog
// (ui-components/dialog: the page stays usable) laid over the top of that tab's terminal, out of the top layer, so it
// is shown and hidden with its tab and never covers another tab, a panel or a dialog. The line under its heading says
// whose ssh asks: the agent of the tab, or the session the tab shows.
//
// The keyboard: the question holds the keyboard of its own tab only. The terminal under it waits for the answer and is
// inert meanwhile (TerminalPanel.vue); whatever would give the keyboard to that terminal (choosing the tab, the
// notification's "Show the question", closing an overlay) gives it to the question (terminal-session.ts `keyboardTo`).
// When the question appears on the tab being looked at, it takes the keyboard from the terminal or from nowhere, never
// from the tab strip, a side panel or a dialog. Escape is Cancel. Once it is answered or withdrawn, the keyboard goes
// back to the terminal.
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { Question } from '../api'
import { watchScrollEnds } from '../scroll-ends'
import { askerName, lookedAt } from '../ssh-questions'
import { focusActiveTerminal, type Tab } from '../workspace'
import PasswordQuestion from './PasswordQuestion.vue'

const props = defineProps<{ question: Question; tab: Tab }>()
const { t } = useI18n()
const el = ref<HTMLDialogElement | null>(null)
const body = ref<InstanceType<typeof PasswordQuestion> | null>(null)

/** Whose ssh asks, in the tab's own words. */
const asker = () => {
  const who = askerName(t, props.tab)
  const session = props.question.session
  if (props.tab.agent) return t('prompt.place.agent', { who, session })
  return props.tab.person ? t('prompt.place.person', { session }) : t('prompt.place.session', { session })
}

/** The keyboard is in this tab's panel or nowhere: the question may take it. */
function free(): boolean {
  const now = document.activeElement
  if (!now || now === document.body) return true
  const panel = el.value?.closest('[role=tabpanel]')
  return Boolean(panel?.contains(now))
}

function takeKeyboard(): void {
  // After the frame in which the terminal may take the keyboard for a tab that has just been shown (TerminalPanel.vue).
  requestAnimationFrame(() =>
    requestAnimationFrame(() => {
      if (!el.value || !lookedAt(props.tab) || !free()) return
      body.value?.first()?.focus()
    }),
  )
}

let stopWatching: (() => void) | null = null

onMounted(async () => {
  stopWatching = watchScrollEnds(el.value!)
  props.tab.session.keyboardTo = () => body.value?.first() ?? null
  await nextTick()
  takeKeyboard()
})

// The tab is shown again (or a view over it closes): the question is what it waits for.
watch(
  () => lookedAt(props.tab),
  (seen) => {
    if (seen) takeKeyboard()
  },
)

onBeforeUnmount(() => {
  stopWatching?.()
  if (props.tab.session.keyboardTo) props.tab.session.keyboardTo = null
  const had = Boolean(el.value?.contains(document.activeElement))
  if (!had) return
  requestAnimationFrame(() => {
    const now = document.activeElement
    if (now && now !== document.body) return
    if (lookedAt(props.tab)) props.tab.session.focus()
    else focusActiveTerminal()
  })
})

function onKey(e: KeyboardEvent): void {
  if (e.key !== 'Escape' || e.defaultPrevented) return
  e.preventDefault()
  e.stopPropagation()
  void body.value?.cancel()
}
</script>

<template>
  <!-- Open from the start and not modal: `open` keeps it out of the top layer, inside the tab (dialog.show()). -->
  <dialog
    ref="el"
    open
    class="tab-question"
    aria-labelledby="prompt-title"
    aria-describedby="prompt-text"
    data-testid="tab-question"
    :data-tab="tab.key"
    @keydown="onKey"
    @mousedown.stop
  >
    <PasswordQuestion ref="body" :question="question" :asker="asker()" />
  </dialog>
</template>
