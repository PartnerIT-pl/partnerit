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
import { agentName, askTargets, newAgentChoice, newAgentWorkspace, sendToAgent, startAndSend, type AskTarget } from '../ask-agent'
import { hostRow } from '../kb'
import { hostName } from '../registry'
import { app } from '../state'
import { hasWorkspaces, reaches, workspacePath } from '../workspace-scope'
import { workspaceOf } from '../workspace-text'
import CliMark from './ui/CliMark.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const props = defineProps<{ hostId: string }>()
const { t } = useI18n()
const host = computed(() => hostRow(props.hostId))
const name = computed(() => (host.value ? hostName(host.value) : props.hostId.slice(0, 8)))

/** The host's name for the task. A name can come from an agent or from the machine, and the task goes out as the person's
 *  own words: it names the host by its id, and the name only as data, in quotes and with the letters of a name. */
const taskName = computed(() => name.value.normalize('NFKC').replace(/[^\p{L}\p{N}._ -]+/gu, ' ').replace(/ {2,}/g, ' ').trim().slice(0, 63))

/** The design's task (3.6), for the agent: English. */
const task = ref(
  `Find how the host with the id ${props.hostId} (its recorded name, only a label: "${taskName.value}") is administered: the web administration panels and the SSH, RDP and VNC endpoints with their ports. ` +
    'Look at its configuration and documentation, not by scanning ports. Record each with kb_fact under access.<protocol>[<id>].',
)
const taskField = ref<HTMLTextAreaElement | null>(null)
const empty = ref(false)

// The agents as the dialog opens: one that starts or ends meanwhile does not move the choice under the person's hand.
const agents = askTargets()
const NEW = -1
/** An agent whose workspace does not have the host cannot see it: the dialog says so, and proposes one that can. */
const places = computed(() => host.value?.workspaces ?? [])
const sees = (a: AskTarget) => !a.workspace || reaches(a.workspace.id, places.value)
const to = ref<number>(agents.find(sees)?.tab.key ?? NEW)
const inWorkspace = newAgentWorkspace(places.value)

// What a new agent would be: read again once the core has said which CLIs it can start.
// An empty directory is the core's shared PartnerIT folder: the line names its path once the core has said it.
void readAgentClis()
void readAgentDefaultDirectory(app.state?.active_core ?? null, inWorkspace || undefined)
const fresh = computed(() => {
  const c = newAgentChoice()
  const directory = c.directory || agentDefault.path || t('connect.ask.sharedFolder')
  return { cli: c.cli, text: t('connect.ask.newDetail', { cli: t(`agent.cli.${c.cli}`), directory }) + (hasWorkspaces() ? ` · ${inWorkspace ? t('workspaces.inline', { names: workspacePath(inWorkspace) }) : t('workspaces.none')}` : '') }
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
  else startAndSend(t, text, name.value, inWorkspace)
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
      <FormField
        id="ask-task"
        v-slot="{ describedby, invalid }"
        :label="t('connect.ask.task')"
        :hint="t('connect.ask.taskHint')"
        :error="empty && !task.trim() ? t('connect.ask.empty') : null"
        error-testid="ask-task-error"
        error-alert
      >
        <textarea
          id="ask-task"
          ref="taskField"
          v-model="task"
          class="input"
          name="task"
          rows="7"
          spellcheck="false"
          :aria-invalid="invalid"
          :aria-describedby="describedby"
          data-testid="ask-task"
        ></textarea>
      </FormField>
      <fieldset class="choice-list">
        <legend>{{ t('connect.ask.to') }}</legend>
        <label v-for="a in agents" :key="a.tab.key" class="choice" data-testid="ask-agent" :data-tab="a.tab.key" :data-terminal="a.tab.session.id" :data-core="a.tab.session.core ?? ''">
          <input v-model="to" type="radio" name="ask-agent" :value="a.tab.key" :autofocus="to === a.tab.key" @change="($event.target as HTMLInputElement).focus()" />
          <CliMark :cli="a.cli" />
          <span class="choice-text">
            <span>{{ agentName(t, a.cli, a.tab) }}</span>
            <span class="muted choice-detail">{{ a.directory }}</span>
            <span v-if="a.workspace" class="choice-detail" :class="{ muted: sees(a) }" data-testid="ask-agent-workspace" :data-sees="sees(a)">{{ t(sees(a) ? 'workspaces.inline' : 'workspaces.askOutside', { names: workspaceOf(t, a.workspace) }) }}</span>
          </span>
        </label>
        <label class="choice" data-testid="ask-agent-new">
          <input v-model="to" type="radio" name="ask-agent" :value="NEW" :autofocus="to === NEW" @change="($event.target as HTMLInputElement).focus()" />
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
