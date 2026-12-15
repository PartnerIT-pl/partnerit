<script setup lang="ts">
// "Ask an agent to find it" (design `direct-connect.md` 3.6; owner's decision 2026-12-15): a prepared task the person
// can edit, sent to an agent the person picks as if typed and sent with Enter (ask-agent.ts). A native modal dialog
// with a form (ui-components/dialog, forms/forms): the task in a text area, one radio per agent running in a tab of the
// window (on any core), or "Start a new agent", which starts the CLI the Start agent dialog would offer, without that
// dialog, and sends the task when its prompt is ready. The task is text for an agent, so it is in English whatever the
// interface's language, like every text the application gives agents (CLAUDE.md, "Language").
import { computed, nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { connectUi } from '../access'
import { agentDefault, readAgentClis, readAgentDefaultDirectory } from '../agent-clis'
import { agentName, askTargets, newAgentChoice, sendToAgent, startAndSend } from '../ask-agent'
import { hostRow } from '../kb'
import { hostName } from '../registry'
import { app } from '../state'
import CliMark from './ui/CliMark.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const props = defineProps<{ hostId: string }>()
const { t } = useI18n()
const host = computed(() => hostRow(props.hostId))
const name = computed(() => (host.value ? hostName(host.value) : props.hostId.slice(0, 8)))

/** The design's task (3.6), for the agent: English. */
const task = ref(
  `Find how host ${name.value} (${props.hostId}) is administered: the web administration panels and the SSH, RDP and VNC endpoints with their ports. ` +
    'Look at its configuration and documentation, not by scanning ports. Record each with kb_fact under access.<protocol>[<id>].',
)
const taskField = ref<HTMLTextAreaElement | null>(null)
const empty = ref(false)

// The agents as the dialog opens: one that starts or ends meanwhile does not move the choice under the person's hand.
const agents = askTargets()
const NEW = -1
const to = ref<number>(agents[0]?.tab.key ?? NEW)

// What a new agent would be: read again once the core has said which CLIs it can start.
// An empty directory is the core's shared PartnerIT folder: the line names its path once the core has said it.
void readAgentClis()
void readAgentDefaultDirectory(app.state?.active_core ?? null)
const fresh = computed(() => {
  const c = newAgentChoice()
  const directory = c.directory || agentDefault.path || t('connect.ask.sharedFolder')
  return { cli: c.cli, text: t('connect.ask.newDetail', { cli: t(`agent.cli.${c.cli}`), directory }) }
})

function send(): void {
  const text = task.value.trim()
  if (!text) {
    empty.value = true
    taskField.value?.focus()
    // In a small window at a large text size the field fills the scrolling part: the message under it is brought in.
    void nextTick(() => document.getElementById('ask-task-error')?.scrollIntoView({ block: 'nearest' }))
    return
  }
  const target = agents.find((a) => a.tab.key === to.value)
  connectUi.ask = null
  if (target) sendToAgent(t, target, text, name.value)
  else startAndSend(t, text, name.value)
}

const close = () => (connectUi.ask = null)
</script>

<template>
  <ModalDialog labelledby="ask-title" describedby="ask-text" @cancel="close()" @dismissed="close()">
    <form class="modal-body ask-agent" novalidate data-testid="ask-agent-dialog" @submit.prevent="send()">
      <div class="modal-head">
        <Icon name="agent" />
        <h2 id="ask-title">{{ t('connect.ask.title', { host: name }) }}</h2>
      </div>
      <!-- The task and the agents scroll by themselves in a small window at a large text size; the buttons stay in view. -->
      <ScrollArea :label="t('connect.ask.scroll')">
      <p id="ask-text">{{ t('connect.ask.text') }}</p>
      <div class="field">
        <label for="ask-task">{{ t('connect.ask.task') }}</label>
        <textarea
          id="ask-task"
          ref="taskField"
          v-model="task"
          class="input"
          name="task"
          rows="7"
          spellcheck="false"
          :aria-invalid="empty && !task.trim() ? 'true' : undefined"
          :aria-describedby="empty && !task.trim() ? 'ask-task-error ask-task-hint' : 'ask-task-hint'"
          data-testid="ask-task"
        ></textarea>
        <p v-if="empty && !task.trim()" id="ask-task-error" class="field-error" role="alert" data-testid="ask-task-error"><Icon name="alert" />{{ t('connect.ask.empty') }}</p>
        <p id="ask-task-hint" class="field-hint">{{ t('connect.ask.taskHint') }}</p>
      </div>
      <fieldset class="choice-list">
        <legend>{{ t('connect.ask.to') }}</legend>
        <label v-for="(a, i) in agents" :key="a.tab.key" class="choice" data-testid="ask-agent" :data-tab="a.tab.key" :data-terminal="a.tab.session.id" :data-core="a.tab.session.core ?? ''">
          <input v-model="to" type="radio" name="ask-agent" :value="a.tab.key" :autofocus="i === 0" />
          <CliMark :cli="a.cli" />
          <span class="choice-text">
            <span>{{ agentName(t, a.cli, a.tab) }}</span>
            <span class="muted choice-detail">{{ a.directory }}</span>
          </span>
        </label>
        <label class="choice" data-testid="ask-agent-new">
          <input v-model="to" type="radio" name="ask-agent" :value="NEW" :autofocus="!agents.length" />
          <CliMark :cli="fresh.cli" />
          <span class="choice-text">
            <span>{{ t('connect.ask.new') }}</span>
            <span class="muted choice-detail" data-testid="ask-agent-new-detail">{{ fresh.text }}</span>
          </span>
        </label>
      </fieldset>
      </ScrollArea>
      <div class="actions">
        <button type="button" class="btn" data-testid="ask-cancel" @click="close()">{{ t('connect.dialog.cancel') }}</button>
        <button type="submit" class="btn btn-primary" data-testid="ask-ok" :data-to="to === NEW ? 'new' : 'agent'"><Icon name="agent" />{{ to === NEW ? t('connect.ask.start') : t('connect.ask.send') }}</button>
      </div>
    </form>
  </ModalDialog>
</template>
