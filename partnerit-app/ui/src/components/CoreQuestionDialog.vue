<script setup lang="ts">
// A question of the linked PartnerIT core that is not about a session (the event `core-question`, answered with
// `core_question_answer`). Today that is one kind: `pairing`, asked while this window is attached and another window
// has proved the core's pairing code. The person confirms only a pairing they started themselves; the core declines it
// by itself after two minutes without an answer.
//
// A native modal dialog (ui-components/dialog), one per question (keyed by its id), on every screen: a pairing can be
// asked while the login screen is shown. Refuse is the safe answer and has the keyboard; Escape refuses too. The two
// buttons look the same: a question that gives access advises neither answer. The time left runs on as in the approval
// panel. The dialog names the core, the other window and the way it came, as facts. A question the core withdraws (answered
// elsewhere, timed out) closes the dialog. Other kinds are not shown: the page would not know their answers.
import { computed, nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, coresApi, type CoreQuestion } from '../api'
import { coreErrorText, coreRow, cores, itemKey, namedText } from '../cores'
import { CORE_KINDS, shownDialog, turnKey, waitingQuestions as waiting } from '../question-turn'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import PlainText from './ui/PlainText.vue'
import ScrollArea from './ui/ScrollArea.vue'
import TimeLeft from './ui/TimeLeft.vue'

const { t, te } = useI18n()

// The window's questions take turns (question-turn.ts): two blocking dialogs never stack.
const current = computed(() => shownDialog('core', cores.questions.filter((q) => CORE_KINDS.includes(q.kind))))
const sending = ref<string | null>(null)
const problem = ref<string | null>(null)
const declineButton = ref<HTMLButtonElement | null>(null)

const payload = computed(() => (current.value?.payload ?? {}) as { key?: string; window?: string; transport?: string })
const transportWords = computed(() => {
  const k = String(payload.value.transport ?? '')
  return te(`cores.question.via.${k}`) ? t(`cores.question.via.${k}`) : k
})
// The core that asks, which need not be the active one.
const askingCore = computed(() => coreRow(current.value?.core) ?? null)

async function answer(q: CoreQuestion, choice: 'confirm' | 'decline'): Promise<void> {
  if (sending.value === itemKey(q.core, q.id)) return
  sending.value = itemKey(q.core, q.id)
  problem.value = null
  try {
    await coresApi.questionAnswer(q.id, choice, q.core)
    forget(q)
  } catch (e) {
    const err = asApiError(e)
    // Already answered or withdrawn: nothing is left to decide.
    if (err.code === 'question_not_found') forget(q)
    else {
      problem.value = coreErrorText(t, te, err)
      await nextTick()
      declineButton.value?.focus()
    }
  } finally {
    if (sending.value === itemKey(q.core, q.id)) sending.value = null
  }
}

function forget(answered: CoreQuestion): void {
  cores.questions = cores.questions.filter((q) => !(q.id === answered.id && q.core === answered.core))
}
</script>

<template>
  <ModalDialog
    v-if="current"
    :key="itemKey(current.core, current.id)"
    :question="turnKey('core', current)"
    labelledby="core-question-title"
    describedby="core-question-text"
    @cancel="answer(current, 'decline')"
    @dismissed="answer(current, 'decline')"
  >
    <div class="modal-body" data-testid="core-question" :data-kind="current.kind" :data-id="current.id">
      <div class="modal-head">
        <Icon name="key" />
        <h2 id="core-question-title">{{ namedText(t, 'cores.question.pairing.title', askingCore) }}</h2>
      </div>
      <!-- The text scrolls when the window is small or the text large; the answers stay in view under it. -->
      <ScrollArea :label="t('cores.question.scroll')">
      <div id="core-question-text" class="stack">
        <p>{{ namedText(t, 'cores.question.pairing.text', askingCore) }}</p>
        <p>{{ t('cores.question.pairing.only') }}</p>
        <p v-if="payload.key">{{ t('cores.question.pairing.key') }}</p>
      </div>
      <dl class="facts" data-testid="core-question-facts">
        <dt>{{ t('cores.question.window') }}</dt>
        <dd class="core-literal" data-testid="core-question-window"><PlainText :text="payload.window || t('cores.question.unnamed')" /></dd>
        <template v-if="payload.key">
          <dt>{{ t('cores.question.key') }}</dt>
          <dd class="core-literal" data-testid="core-question-key">{{ payload.key }}</dd>
        </template>
        <dt>{{ t('cores.question.through') }}</dt>
        <dd data-testid="core-question-transport">{{ transportWords }}</dd>
      </dl>
      <p v-if="!current.until" class="muted">{{ t('cores.question.pairing.timeout') }}</p>
      <p v-if="waiting > 0" class="muted" data-testid="core-question-waiting">{{ t('cores.question.waiting', { n: waiting }) }}</p>
      </ScrollArea>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="core-question-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <div class="actions">
        <TimeLeft :until="current.until" label="approvals.timeLeft" testid="core-question-time" />
        <button ref="declineButton" type="button" class="btn" autofocus :disabled="sending === itemKey(current.core, current.id)" data-testid="core-question-decline" @click="answer(current, 'decline')">
          {{ t('cores.question.pairing.decline') }}
        </button>
        <ApproveButton class="btn" :disabled="sending === itemKey(current.core, current.id)" data-testid="core-question-confirm" @approve="answer(current, 'confirm')">
          {{ t('cores.question.pairing.confirm') }}
        </ApproveButton>
      </div>
    </div>
  </ModalDialog>
</template>
