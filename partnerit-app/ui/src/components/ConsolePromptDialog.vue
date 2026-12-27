<script setup lang="ts">
// The password a device asks for in an agent's console (crates/services/src/console_prompts.rs): one at a time, as a native
// modal dialog keyed by the question, with the parts of the VNC question (VncPromptDialog.vue). A person's own console asks
// nothing here: the person types in its tab.
//   - What the device wrote is quoted, with a line that says it is the device's: any machine can write "Password for root".
//   - Over Telnet the warning stands before the field, and again in a few words right at it in a short window.
//   - An empty password is an answer: some devices have none.
//   - After Cancel the device still waits; the text says so, because the agent then has to leave the question.
// The typed password is read from the field when it is sent, the field is cleared at once, and the value goes to Rust
// only (`console_prompt_answer`): no v-model, no store, no event, no log. Autocomplete is off, so that no WebView offers
// to keep it.
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError } from '../api'
import { coreTag, itemKey } from '../cores'
import { deadlineOf } from '../question-deadlines'
import { justShown, shownDialog, turnKey, waitingQuestions as waiting } from '../question-turn'
import { services } from '../services'
import { errorText } from '../text'
import AgentText from './ui/AgentText.vue'
import ApproveButton from './ui/ApproveButton.vue'
import FieldRisk from './ui/FieldRisk.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import PlainText from './ui/PlainText.vue'
import ScrollArea from './ui/ScrollArea.vue'
import TimeLeft from './ui/TimeLeft.vue'

const { t, te } = useI18n()
const current = computed(() => shownDialog('console', services.consolePrompts))
/** When the core ends this question by itself (question-deadlines.ts). */
const until = computed(() => (current.value ? deadlineOf('console', current.value.core, current.value.id) : null))
const field = ref<HTMLInputElement | null>(null)
const problem = ref<string | null>(null)
const sending = ref<string | null>(null)
/** The shown question's key: question ids are each core's own. */
const currentKey = computed(() => (current.value ? itemKey(current.value.core, current.value.id) : null))
const busy = computed(() => currentKey.value !== null && sending.value === currentKey.value)
watch(currentKey, () => (problem.value = null))

/** Answers the question of `key` (its core and id); nothing happens when another question is shown by now. */
async function send(key: string, choice: 'text' | 'cancel'): Promise<void> {
  const q = current.value
  if (!q || itemKey(q.core, q.id) !== key || sending.value === key) return
  let value: string | undefined
  if (choice === 'text') value = field.value?.value ?? ''
  // A key meant for what stood here until now sends no empty answer.
  if (value === '' && justShown()) return
  if (field.value) field.value.value = ''
  sending.value = key
  problem.value = null
  try {
    await api.consolePromptAnswer(q.id, choice, value, q.core)
  } catch (e) {
    if (currentKey.value === key) problem.value = errorText(t, te, asApiError(e))
  } finally {
    value = undefined
    if (sending.value === key) sending.value = null
  }
}
</script>

<template>
  <ModalDialog
    v-if="current"
    :key="currentKey!"
    :question="turnKey('console', current)"
    labelledby="console-prompt-title"
    describedby="console-prompt-text"
    @cancel="send(currentKey!, 'cancel')"
    @dismissed="send(currentKey!, 'cancel')"
  >
    <div class="modal-body prompt" data-testid="console-prompt" :data-kind="current.kind" :data-interface="current.interface">
      <div class="modal-head">
        <Icon name="lock" />
        <h2 id="console-prompt-title" data-testid="console-prompt-title">{{ t('console.prompt.kind.password') }}</h2>
      </div>
      <p id="console-prompt-text" class="field-hint">{{ t('console.prompt.text') }}</p>
      <!-- What the question is about scrolls when the window is small; the field and the buttons stay in view. -->
      <ScrollArea :label="t('prompt.details')">
        <p v-if="current.unencrypted" class="message" data-tone="warning" data-testid="console-prompt-unencrypted">
          <Icon name="alert" /><span>{{ t('console.unencrypted.password') }}</span>
        </p>
        <div class="handover-purpose">
          <p class="handover-label">{{ t('console.prompt.says') }}</p>
          <blockquote class="handover-quote" data-testid="console-prompt-says"><AgentText :text="current.prompt" :label="t('console.prompt.says')" /></blockquote>
        </div>
        <dl class="facts">
          <template v-if="coreTag(t, current.core)">
            <dt>{{ t('cores.tag.label') }}</dt>
            <dd data-testid="question-core" :data-core="current.core">{{ coreTag(t, current.core) }}</dd>
          </template>
          <dt>{{ t(current.interface === 'serial' ? 'connect.field.serial_port' : 'console.prompt.device') }}</dt>
          <dd data-testid="console-prompt-target"><PlainText :text="current.target" /></dd>
          <template v-if="current.account">
            <dt>{{ t('connect.field.account') }}</dt>
            <dd data-testid="console-prompt-account"><strong><PlainText :text="current.account" /></strong></dd>
          </template>
          <dt>{{ t('prompt.label.session') }}</dt>
          <dd data-testid="console-prompt-session"><PlainText :text="current.session" /></dd>
        </dl>
      </ScrollArea>
      <form class="prompt-form" @submit.prevent="send(currentKey!, 'text')">
        <FormField id="console-prompt-field" :label="t('console.prompt.field')" :hint="t('console.prompt.empty')" :note="t('console.prompt.neverStored')">
          <template #default="{ describedby }">
            <FieldRisk v-if="current.unencrypted" :text="t('vnc.prompt.riskOpen')" />
            <input
              id="console-prompt-field"
              ref="field"
              name="console-password"
              type="password"
              class="input"
              data-testid="console-prompt-field"
              autocomplete="off"
              autocapitalize="none"
              autocorrect="off"
              spellcheck="false"
              autofocus
              :aria-describedby="describedby"
              :disabled="busy"
            />
          </template>
        </FormField>
        <div class="actions">
          <TimeLeft :until="until" testid="console-prompt-time" />
          <button type="button" class="btn" data-testid="console-prompt-cancel" :disabled="busy" @click="send(currentKey!, 'cancel')">{{ t('prompt.cancel') }}</button>
          <ApproveButton own type="submit" class="btn btn-primary" data-testid="console-prompt-submit" :disabled="busy">{{ t('console.prompt.submit') }}</ApproveButton>
        </div>
      </form>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="console-prompt-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <p v-if="waiting" class="field-hint" data-testid="console-prompt-waiting">{{ t('prompt.waiting', { n: waiting }) }}</p>
    </div>
  </ModalDialog>
</template>
