<script setup lang="ts">
// One command of an RDP session's PowerShell (PowerShellPanel.vue): when it began, who ran it and how it stands on one line,
// the command and its output under it. Both texts come from an agent or a server: they are shown as text only, with unseen
// characters as their codes (ui/PlainText.vue). A long one shows its first lines, and a button that says how many there are
// opens the rest. PowerShell writes the output when a command ends, so a running one says that instead of showing nothing.
import { computed, nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { PowerShellEntry } from '../api'
import { firstLines } from '../powershell-log'
import { byWords, entryWords } from '../powershell-text'
import { formatSize } from '../text'
import Icon from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'

const props = defineProps<{ entry: PowerShellEntry; core: string | null }>()
const { t } = useI18n()

const COMMAND_LINES = 12
const OUTPUT_LINES = 20
const words = computed(() => entryWords(t, props.entry))
const command = computed(() => firstLines(props.entry.command, COMMAND_LINES))
const output = computed(() => firstLines(props.entry.output ?? '', OUTPUT_LINES))
const whole = ref({ command: false, output: false })
const item = ref<HTMLElement | null>(null)
/** A long text that closes would leave the person among later commands: its command stays in view. */
async function toggle(part: 'command' | 'output'): Promise<void> {
  whole.value[part] = !whole.value[part]
  if (whole.value[part]) return
  await nextTick()
  item.value?.scrollIntoView({ block: 'nearest' })
}
</script>

<template>
  <li ref="item" class="ps-entry" data-testid="powershell-entry" :data-number="entry.number" :data-state="entry.state" :data-by="entry.by.kind" :data-kind="entry.kind">
    <p class="ps-entry-head">
      <span class="ps-entry-time">{{ words.time }}</span>
      <strong class="ps-entry-by" data-testid="powershell-entry-by"><PlainText :text="byWords(t, entry, core)" /></strong>
      <span class="ps-entry-state" :data-wrong="words.wrong || undefined" data-testid="powershell-entry-state"><Icon :name="words.icon" /><span>{{ words.text }}</span></span>
    </p>
    <p v-if="entry.kind === 'password'" class="ps-entry-password"><Icon name="lock" /><span>{{ t('powershell.entry.password') }} <code><PlainText :text="entry.command" /></code></span></p>
    <template v-else>
      <pre class="ps-command" data-testid="powershell-entry-command"><span class="visually-hidden">{{ t('powershell.entry.commandLabel') }} </span><PlainText lines :text="whole.command ? entry.command : command.text" /></pre>
      <button v-if="command.cut" type="button" class="btn btn-sm btn-quiet" :aria-expanded="whole.command" @click="toggle('command')">
        <Icon name="chevronDown" />{{ whole.command ? t('powershell.entry.foldCommand') : t('powershell.entry.wholeCommand', { n: command.total }) }}
      </button>
      <p v-if="entry.command_cut" class="ps-entry-note">{{ t('powershell.entry.commandCut') }}</p>
    </template>
    <p v-if="entry.state === 'running' && entry.kind === 'command'" class="ps-entry-note" data-testid="powershell-entry-running">{{ t('powershell.entry.outputLater') }}</p>
    <template v-else-if="entry.output">
      <pre class="ps-output" data-testid="powershell-entry-output"><span class="visually-hidden">{{ t('powershell.entry.outputLabel') }} </span><PlainText lines :text="whole.output ? entry.output : output.text" /></pre>
      <button v-if="output.cut" type="button" class="btn btn-sm btn-quiet" :aria-expanded="whole.output" data-testid="powershell-entry-whole" @click="toggle('output')">
        <Icon name="chevronDown" />{{ whole.output ? t('powershell.entry.foldOutput') : t('powershell.entry.wholeOutput', { n: output.total }) }}
      </button>
      <p v-if="entry.output_cut_from !== null" class="ps-entry-note">{{ t('powershell.entry.outputCut', { size: formatSize(entry.output_cut_from) }) }}</p>
    </template>
    <p v-else-if="entry.state === 'done' && entry.kind === 'command'" class="ps-entry-note">{{ t(entry.output === null ? 'powershell.entry.outputMissing' : 'powershell.entry.outputNone') }}</p>
  </li>
</template>
