<script setup lang="ts">
// The questions of `ssh` and `su` in the workspace (ssh-questions.ts decides where each one is shown, question-turn.ts when):
//   - a question whose session has an open tab is shown on that tab (TabQuestion.vue). When the person is not looking at
//     that tab, the tab is marked (TerminalWorkspace.vue) and a notification here names who asks and offers to show the
//     question; nothing covers the other work meanwhile;
//   - a question no open tab belongs to is shown as before: a native modal dialog for the whole workspace, naming the
//     core, the session and, when an agent caused it, the conversation. Closing it (Escape) is Cancel. It is keyed by
//     the question, so a question asked again is a new dialog and a withdrawn one closes it; focus then goes back, or to
//     the terminal.
// The security-key notices do not block; they are shown in the notifications region (ToastRegion.vue).
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { itemKey } from '../cores'
import { announce, notify, withdraw } from '../notify'
import { showView } from '../panels'
import { awayQuestion, questionOn, shownDialog, turnKey } from '../question-turn'
import { services } from '../services'
import { askerName, tabOfAsker } from '../ssh-questions'
import { activate, isShown, workspace } from '../workspace'
import ModalDialog from './ui/ModalDialog.vue'
import PasswordQuestion from './PasswordQuestion.vue'

const { t, te } = useI18n()
const body = ref<InstanceType<typeof PasswordQuestion> | null>(null)
const TOAST = 'ssh-question'

const kindTitle = (kind: string) => (te(`prompt.kind.${kind}`) ? t(`prompt.kind.${kind}`) : t('prompt.kind.other'))

// A question waits on a tab the person is not looking at: one notification says who asks and shows the question on
// request. It is replaced by the next such question and withdrawn once the question is in view or gone.
let offered: string | null = null
watch(
  () => {
    const q = awayQuestion.value
    const tab = q && tabOfAsker(q)
    return q && tab ? `${itemKey(q.core, q.id)}@${tab.key}` : null
  },
  (now) => {
    if (now === offered) return
    offered = now
    const q = awayQuestion.value
    const tab = q && tabOfAsker(q)
    if (!now || !q || !tab) {
      withdraw(TOAST)
      return
    }
    const who = askerName(t, tab)
    notify(
      {
        key: TOAST,
        tone: 'info',
        icon: 'lock',
        title: t('prompt.toast.title', { who }),
        text: t('prompt.toast.text', { kind: kindTitle(q.kind), session: q.session }),
        testid: 'toast-prompt',
        action: {
          label: t('prompt.toast.show'),
          testid: 'toast-prompt-show',
          // The tab is shown; its question takes the keyboard (TabQuestion.vue).
          run: () => {
            showView(null)
            activate(tab.key)
            requestAnimationFrame(() => tab.session.focus())
          },
        },
      },
      'assertive',
    )
  },
  { immediate: true },
)

// A question that appears on the tab being looked at is said once for a screen reader; its controls take the keyboard,
// unless the person is typing in that tab (question-turn.ts).
const onTab = computed(() => {
  if (awayQuestion.value !== null) return null
  for (const tab of workspace.tabs.filter((x) => isShown(x.key))) {
    const q = questionOn(tab)
    if (q) return { q, tab }
  }
  return null
})
watch(
  () => (onTab.value ? itemKey(onTab.value.q.core, onTab.value.q.id) : null),
  (key, before) => {
    if (key && key !== before && onTab.value) {
      announce(t('prompt.tab.announce', { who: askerName(t, onTab.value.tab), kind: kindTitle(onTab.value.q.kind) }), 'assertive')
    }
  },
)

const current = computed(() => shownDialog('ssh', services.prompts.questions))
</script>

<template>
  <ModalDialog
    v-if="current"
    :key="itemKey(current.core, current.id)"
    :question="turnKey('ssh', current)"
    labelledby="prompt-title"
    describedby="prompt-text"
    @cancel="body?.cancel()"
    @dismissed="body?.cancel()"
  >
    <PasswordQuestion ref="body" :question="current" />
  </ModalDialog>
</template>
