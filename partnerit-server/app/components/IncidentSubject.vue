<script setup lang="ts">
// Which tool did what with which file or command, in one sentence and the subject after it. `brief`: the tool and the
// subject alone, for a row of the list.
import type { IncidentRow } from '~/utils/api-types'

const props = defineProps<{ incident: IncidentRow; brief?: boolean }>()
const { t } = useI18n()
const tool = computed(() => props.incident.agent_tool ?? props.incident.origin?.tool ?? null)
const subject = computed(() => props.incident.subject ?? null)
const said = computed(() => {
  const kind = subject.value?.kind
  if (!tool.value) return kind ? t(`incidents.did.${kind}`) : ''
  // What became of a command with a secret; an older record, or a later word, says only that the tool was given it.
  const became = props.incident.command
  if (kind !== 'file' && (became === 'ran' || became === 'held' || became === 'refused')) {
    const how = became === 'ran' && /hook/.test(props.incident.origin?.kind ?? '') ? 'allowed' : became
    return t(`incidents.did.${how}.${kind ?? 'text'}`, { tool: tool.value })
  }
  if (!kind) return t('incidents.did.tool', { tool: tool.value })
  if (props.incident.route === 'command') return t(`incidents.did.before.${kind}`, { tool: tool.value })
  const reads = kind === 'file' && /^(read|view|grep|read_file|notebookread)$/i.test(tool.value)
  return t(`incidents.did.after.${reads ? 'read' : kind}`, { tool: tool.value })
})
/** Not when the excerpt under the sentence is the command itself. */
const repeated = computed(() => props.incident.route === 'command' && subject.value?.kind === 'command' && Boolean(props.incident.excerpt))
</script>

<template>
  <span v-if="brief && (tool || subject)" class="cell-lines incident-subject">
    <span v-if="tool"><code>{{ tool }}</code></span>
    <span v-if="subject"><span class="visually-hidden">{{ `${t(`incidents.did.${subject.kind}`)}: ` }}</span><code dir="ltr"><PlainText :text="subject.text" /></code></span>
  </span>
  <template v-else-if="!brief && said">{{ said }}<template v-if="subject && !repeated">{{ ' ' }}<code dir="ltr"><PlainText :text="subject.text" /></code></template></template>
  <NoValue v-else-if="brief" />
</template>
