<script setup lang="ts">
// One issue in a list: its state, its title, and under it what tells it apart (identifier, place, what it waits for, who
// made it). The content only: the list decides what it is, a button or an item of a tree (IssuesView.vue).
// The title is text that an agent may have written: plain text, cut to two lines by the style, whole in the page of the
// issue.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { AGENT_CLIS } from '../agent-clis'
import { actorWord, hostWord, markOf, placeWord, priorityMark, priorityWord, stateWord, typeWord } from '../issue-text'
import type { IssueRow } from '../issues-api'
import { cliWords } from '../who-text'
import CliMark from './ui/CliMark.vue'
import Icon from './ui/Icon.vue'

const props = defineProps<{ issue: IssueRow; /** The list is already of one system or one host. */ noSystem?: boolean; noHost?: boolean }>()
const { t, te } = useI18n()
const mark = computed(() => markOf(props.issue))
const agent = computed(() => (props.issue.created_by?.kind === 'agent' ? props.issue.created_by : null))
const cli = computed(() => (agent.value?.cli && (AGENT_CLIS as readonly string[]).includes(agent.value.cli) ? agent.value.cli : null))
const waits = computed(() => (props.issue.status === 'closed' ? [] : props.issue.blocked_by))
</script>

<template>
  <span class="issue-mark" :data-state="mark.state"><Icon :name="mark.icon" /><span class="visually-hidden">{{ stateWord(t, te, mark.state) }}, </span></span>
  <span class="issue-text">
    <span class="issue-title" data-testid="issue-title">{{ issue.title }}</span>
    <span class="issue-meta">
      <span class="visually-hidden">, </span>
      <code>{{ issue.id }}</code>
      <span v-if="!noSystem">{{ placeWord(t, issue.db) }}</span>
      <span v-if="!noHost && issue.host"><Icon name="server" />{{ hostWord(issue.host) }}</span>
      <span v-if="issue.issue_type !== 'task'">{{ typeWord(t, te, issue.issue_type) }}</span>
      <span v-if="waits.length" data-testid="issue-waits">{{ t('issues.row.waits', { ids: waits.slice(0, 2).join(', ') }) }}<template v-if="waits.length > 2">{{ ' ' }}{{ t('issues.row.waitsMore', { n: waits.length - 2 }) }}</template></span>
      <span v-if="issue.status === 'in_progress' && issue.assignee" data-testid="issue-assignee">{{ actorWord(t, te, issue.assignee) }}</span>
      <span v-if="agent" data-testid="issue-by-agent"><CliMark v-if="cli" :cli="cli" /><Icon v-else name="agent" />{{ t('issues.row.byAgent', { agent: agent.cli ? cliWords(t, te, agent.cli) : t('person.agentUnknown') }) }}</span>
    </span>
  </span>
  <span class="issue-priority" :data-urgent="issue.priority === 0 && issue.status !== 'closed'"><span aria-hidden="true">{{ priorityMark(issue.priority) }}</span><span class="visually-hidden">, {{ t('issues.priority.label') }}: {{ priorityWord(t, te, issue.priority) }}</span></span>
</template>
