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
// from the tab strip, a side panel or a dialog. While the person types in the terminal, a question that is not of their own
// making leaves them the keyboard and says how to come to it (`calm`, question-turn.ts); the terminal is not inert then.
// Escape is Cancel. Once it is answered, the keyboard goes back to the terminal; when it goes away by itself,
// the keyboard rests first (keyboard-hold.ts).
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { Question } from '../api'
import { calmOn, openQuestion, turnKey } from '../question-turn'
import { watchScrollEnds } from '../scroll-ends'
import { askerName, lookedAt } from '../ssh-questions'
import { focusActiveTerminal, workspace, type Tab } from '../workspace'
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

/** The keyboard stays in the terminal until the person stops typing or comes here. */
const calm = computed(() => calmOn(props.tab))

/** The keyboard is in this tab's panel, or nowhere while this is the tab that is worked in: the question may take it. Beside
 *  another tab it waits for the person to come here. */
function free(): boolean {
  const now = document.activeElement
  if (!now || now === document.body) return workspace.activeKey === props.tab.key
  const panel = el.value?.closest('[role=tabpanel]')
  return Boolean(panel?.contains(now))
}

function takeKeyboard(): void {
  // After the frame in which the terminal may take the keyboard for a tab that has just been shown (TerminalPanel.vue).
  requestAnimationFrame(() =>
    requestAnimationFrame(() => {
      if (!el.value || calm.value || !lookedAt(props.tab) || !free()) return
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
watch(calm, (on) => {
  if (!on) takeKeyboard()
})

onBeforeUnmount(() => {
  stopWatching?.()
  if (props.tab.session.keyboardTo) props.tab.session.keyboardTo = null
  const had = Boolean(el.value?.contains(document.activeElement))
  if (!had) return
  // Under the dialog that holds the keyboard for now, nothing takes it.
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
    :data-question="turnKey('ssh', question)"
    :data-calm="calm || undefined"
    @keydown="onKey"
    @focusin="calm && openQuestion()"
    @mousedown.stop
  >
    <PasswordQuestion ref="body" :question="question" :asker="asker()" :calm="calm" />
  </dialog>
</template>
