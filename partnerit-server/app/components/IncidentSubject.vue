<script setup lang="ts">
// Which tool did what with which file or command, in one sentence and the subject after it. `brief`: the tool and the
// subject alone, for a row of the list.
import type { IncidentRow } from '~/utils/api-types'

const props = defineProps<{ incident: IncidentRow; brief?: boolean }>()
const { t } = useI18n()
const tool = computed(() => props.incident.agent_tool ?? props.incident.origin?.tool ?? null)
const subject = computed(() => props.incident.subject ?? null)
/** The catalogue key of the sentence; the tool's name goes into it as PlainText, for it is a text the agent's CLI gave. */
const said = computed(() => {
  const kind = subject.value?.kind
  if (!tool.value) return kind ? `incidents.did.${kind}` : ''
  // What became of a command with a secret; an older record, or a later word, says only that the tool was given it.
  const became = props.incident.command
  if (kind !== 'file' && (became === 'ran' || became === 'held' || became === 'refused')) {
    const how = became === 'ran' && /hook/.test(props.incident.origin?.kind ?? '') ? 'allowed' : became
    return `incidents.did.${how}.${kind ?? 'text'}`
  }
  if (!kind) return 'incidents.did.tool'
  if (props.incident.route === 'command') return `incidents.did.before.${kind}`
  const reads = kind === 'file' && /^(read|view|grep|read_file|notebookread)$/i.test(tool.value)
  return `incidents.did.after.${reads ? 'read' : kind}`
})
/** Not when the excerpt under the sentence is the command itself. */
const repeated = computed(() => props.incident.route === 'command' && subject.value?.kind === 'command' && Boolean(props.incident.excerpt))
/** For a row of the list: the words of a command, so that a short one (an option, a name) goes to the next line whole. Only a
 *  longer one, a path or an address, breaks inside. */
const words = computed(() => (subject.value?.text ?? '').split(/(\s+)/).filter(Boolean).map((text) => ({ text, short: text.length <= 22 && text.trim() !== '' })))
</script>

<template>
  <span v-if="brief && (tool || subject)" class="cell-lines incident-subject">
    <span v-if="tool"><code dir="ltr"><PlainText :text="tool" /></code></span>
    <span v-if="subject"><span class="visually-hidden">{{ `${t(`incidents.did.${subject.kind}`)}: ` }}</span><code dir="ltr"><template v-for="(word, i) in words" :key="i"><span v-if="word.short" class="word"><PlainText :text="word.text" /></span><PlainText v-else :text="word.text" /></template></code></span>
  </span>
  <template v-else-if="!brief && said"><i18n-t :keypath="said" scope="global"><template #tool><bdi><PlainText :text="tool ?? ''" /></bdi></template></i18n-t><template v-if="subject && !repeated">{{ ' ' }}<code dir="ltr"><PlainText :text="subject.text" /></code></template></template>
  <NoValue v-else-if="brief" />
</template>
