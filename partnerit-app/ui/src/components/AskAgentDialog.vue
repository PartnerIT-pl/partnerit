<script setup lang="ts">
// "Ask an agent to find it" (design `direct-connect.md` 3.6): a prepared task the person can edit, typed into the prompt
// of an agent the person picks, without pressing Enter: the person reads it there and sends it. A native modal dialog
// with a form (ui-components/dialog, forms/forms): the task in a text area, one radio per running agent of the shown
// core, or "Start a new agent" (the start dialog opens, and once the agent has started a notification offers to type
// the task into it). The task is text for an agent, so it is in English whatever the interface's language, like every
// text the application gives agents (CLAUDE.md, "Language").
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { connectUi } from '../access'
import { shownCore } from '../api'
import { hostRow } from '../kb'
import { notify, announce } from '../notify'
import { ui } from '../panels'
import { hostName } from '../registry'
import { services } from '../services'
import { activate, tabOfTerminal, workspace } from '../workspace'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'

const props = defineProps<{ hostId: string }>()
const { t } = useI18n()
const core = shownCore()
const host = computed(() => hostRow(props.hostId))
const name = computed(() => (host.value ? hostName(host.value) : props.hostId.slice(0, 8)))

/** The design's task (3.6), for the agent: English. */
const task = ref(
  `Find how host ${name.value} (${props.hostId}) is administered: the web administration panels and the SSH, RDP and VNC endpoints with their ports. ` +
    'Look at its configuration and documentation, not by scanning ports. Record each with kb_fact under access.<protocol>[<id>].',
)
const NEW = '\u0000new'
const agents = computed(() => services.agents.filter((a) => !a.ended && tabOfTerminal(a.terminal, a.core ?? core)))
const to = ref<string>(agents.value[0]?.terminal ?? NEW)

const agentLabel = (cli: string, terminal: string) => {
  const tab = tabOfTerminal(terminal, core)
  return tab ? t('person.agentTab', { cli: t(`agent.cli.${cli}`), tab: tab.number }) : t(`agent.cli.${cli}`)
}

/** Types the text into the agent's terminal as a paste (bracketed when the program asked for it), without Enter. */
function typeInto(terminal: string, text: string): boolean {
  const tab = tabOfTerminal(terminal, core)
  if (!tab) return false
  activate(tab.key)
  tab.session.term.paste(text.replace(/\s*\n\s*/g, ' ').trim())
  requestAnimationFrame(() => tab.session.focus())
  return true
}

function send(): void {
  const text = task.value.trim()
  if (!text) return
  connectUi.ask = null
  if (to.value !== NEW) {
    if (typeInto(to.value, text)) announce(t('connect.ask.typed'))
    return
  }
  // A new agent: the start dialog; the first agent that appears afterwards is offered the task.
  const before = new Set(services.agents.map((a) => a.terminal))
  ui.agentStartOpen = true
  const until = Date.now() + 5 * 60_000
  const stop = setInterval(() => {
    const fresh = services.agents.find((a) => !before.has(a.terminal) && !a.ended)
    const tab = fresh ? tabOfTerminal(fresh.terminal, fresh.core ?? core) : undefined
    if (!fresh || !tab || tab.session.state.status !== 'running') {
      // The start was cancelled (no agent tab is starting), or nothing came in five minutes: nothing is offered.
      const starting = workspace.tabs.some((x) => x.agent && !before.has(x.session.id ?? ''))
      if ((!ui.agentStartOpen && !starting) || Date.now() > until) clearInterval(stop)
      return
    }
    clearInterval(stop)
    notify({
      key: `ask-${props.hostId}`,
      tone: 'info',
      icon: 'agent',
      title: t('connect.ask.readyTitle', { agent: agentLabel(fresh.cli, fresh.terminal) }),
      text: t('connect.ask.readyText', { host: name.value }),
      testid: 'toast-ask-ready',
      action: { label: t('connect.ask.typeNow'), run: () => typeInto(fresh.terminal, text), testid: 'toast-ask-type' },
    })
  }, 500)
}

const close = () => (connectUi.ask = null)
</script>

<template>
  <ModalDialog labelledby="ask-title" describedby="ask-text" @cancel="close()" @dismissed="close()">
    <form class="modal-body ask-agent" data-testid="ask-agent-dialog" @submit.prevent="send()">
      <div class="modal-head">
        <Icon name="agent" />
        <h2 id="ask-title">{{ t('connect.ask.title', { host: name }) }}</h2>
      </div>
      <p id="ask-text">{{ t('connect.ask.text') }}</p>
      <div class="field">
        <label for="ask-task">{{ t('connect.ask.task') }}</label>
        <textarea class="input" id="ask-task" v-model="task" name="task" rows="7" spellcheck="false" aria-describedby="ask-task-hint" data-testid="ask-task"></textarea>
        <p id="ask-task-hint" class="field-hint">{{ t('connect.ask.taskHint') }}</p>
      </div>
      <fieldset class="choice-list">
        <legend>{{ t('connect.ask.to') }}</legend>
        <label v-for="(a, i) in agents" :key="a.terminal" class="choice" data-testid="ask-agent" :data-terminal="a.terminal">
          <input v-model="to" type="radio" name="ask-agent" :value="a.terminal" :autofocus="i === 0" />
          <span class="choice-text">
            <span>{{ agentLabel(a.cli, a.terminal) }}</span>
            <span class="muted choice-detail">{{ a.current_directory }}</span>
          </span>
        </label>
        <label class="choice" data-testid="ask-agent-new">
          <input v-model="to" type="radio" name="ask-agent" :value="NEW" :autofocus="!agents.length" />
          <span class="choice-text"><span>{{ t('connect.ask.new') }}</span></span>
        </label>
      </fieldset>
      <div class="actions">
        <button type="button" class="btn" data-testid="ask-cancel" @click="close()">{{ t('connect.dialog.cancel') }}</button>
        <button type="submit" class="btn btn-primary" data-testid="ask-ok"><Icon name="keyboard" />{{ to === NEW ? t('connect.ask.start') : t('connect.ask.type') }}</button>
      </div>
    </form>
  </ModalDialog>
</template>
