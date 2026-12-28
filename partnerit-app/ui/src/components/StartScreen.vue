<script setup lang="ts">
// What the window shows while no tab is open, also when it opens (owner's decision 7): the three ways to begin, each
// with its shortcut, none of them preferred. Under "Start an agent" stands the agent last started on the core in use
// with its directory, since the dialog opens with that choice; when it would not start now (the CLI is gone or logged
// out, the directory is gone) the reason stands there instead, before the person presses.
// Tabs that are in windows of their own are listed under the three ways, with the way to each and back (TabsElsewhere.vue).
// Nothing is started by itself. The first button takes the keyboard when nothing else has it, so Enter opens a
// terminal and the arrow keys or Tab reach the others.
import { onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { connectUi } from '../access'
import { agentChoice, agentChoiceProblem, agentMemory, agentProblemParts, checkAgentDirectory } from '../agent-clis'
import { activeCore, coreShortName } from '../cores'
import { keysOf } from '../keyboard'
import { side, ui, view } from '../panels'
import { openTab } from '../workspace'
import { tabsElsewhere } from '../tab-moves'
import TabsElsewhere from './TabsElsewhere.vue'
import CodeText from './ui/CodeText.vue'
import Icon from './ui/Icon.vue'

const { t } = useI18n()
const first = ref<HTMLButtonElement | null>(null)

// The remembered choice is read when the core in use changes (agent-clis.ts); whether its directory is still there is asked after
// that. Not the login of the CLIs: some of them ask their provider for it, and the window's start makes no connection the
// person did not ask for. The Start agent dialog reads it, and the core refuses a start without a login.
watch(
  () => [agentMemory.core, agentMemory.remembered],
  () => agentMemory.core && void checkAgentDirectory(),
  { immediate: true },
)

onMounted(() => {
  requestAnimationFrame(() => {
    const holder = document.activeElement
    if ((!holder || holder === document.body) && !view() && !side()) first.value?.focus()
  })
})
</script>

<template>
  <section class="start-screen" aria-labelledby="start-title" data-testid="start-screen">
    <div class="start-body">
      <h2 id="start-title">{{ t('start.title') }}</h2>
      <ul class="start-list">
        <li>
          <button ref="first" type="button" class="btn start-item" data-start data-testid="start-terminal" aria-describedby="start-terminal-note" aria-keyshortcuts="Control+Shift+T" @click="openTab()">
            <Icon name="terminal" /><span class="start-name">{{ t('terminal.new') }}</span><span class="start-keys" aria-hidden="true">{{ keysOf('newTerminal') }}</span>
          </button>
          <p id="start-terminal-note" class="start-note">{{ activeCore() && activeCore()!.transport !== 'local' ? t('start.terminalOn', { core: coreShortName(t, activeCore()) }) : t('start.terminal') }}</p>
        </li>
        <li>
          <button type="button" class="btn start-item" data-testid="start-agent-last" aria-describedby="start-agent-note" aria-haspopup="dialog" aria-keyshortcuts="Control+Shift+N" @click="ui.agentStartOpen = true">
            <Icon name="agent" /><span class="start-name">{{ t('agent.start.title') }}</span><span class="start-keys" aria-hidden="true">{{ keysOf('startAgent') }}</span>
          </button>
          <div id="start-agent-note" class="start-note" data-testid="start-agent-note" :data-problem="(agentMemory.remembered && agentChoiceProblem) || undefined">
            <p v-if="!agentMemory.remembered">{{ t('start.agent') }}</p>
            <template v-else>
              <p class="start-last"><span>{{ t('start.agentLast', { cli: t(`agent.cli.${agentChoice.cli.value}`) }) }}</span> <code v-if="agentChoice.directory.value">{{ agentChoice.directory.value }}</code><span v-else>{{ t('start.agentShared') }}</span></p>
              <p v-if="agentChoiceProblem" class="message" data-tone="warning" data-testid="start-agent-problem"><Icon name="alert" /><span><CodeText :parts="agentProblemParts(t) ?? []" /></span></p>
            </template>
          </div>
        </li>
        <li>
          <button type="button" class="btn start-item" data-testid="start-connect" aria-describedby="start-connect-note" aria-haspopup="dialog" aria-keyshortcuts="Control+Shift+O" @click="connectUi.picker = true">
            <Icon name="plug" /><span class="start-name">{{ t('connect.picker.title') }}</span><span class="start-keys" aria-hidden="true">{{ keysOf('connect') }}</span>
          </button>
          <p id="start-connect-note" class="start-note">{{ t('start.connect') }}</p>
        </li>
      </ul>
      <section v-if="tabsElsewhere().length" class="start-elsewhere" aria-labelledby="start-elsewhere-title" data-testid="start-elsewhere">
        <h3 id="start-elsewhere-title">{{ t('tabWindow.elsewhere', { n: tabsElsewhere().length }) }}</h3>
        <TabsElsewhere />
      </section>
    </div>
  </section>
</template>
