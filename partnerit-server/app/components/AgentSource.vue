<script setup lang="ts">
// Where an agent's fact comes from: "recorded by an agent", the channel and the session it was learned over, and, on
// demand (a disclosure, so it opens by keyboard and on a touch screen alike), its basis, its author, when it was recorded
// and which core uploaded it. `also` says that a collector has the same key: the row is the collector's fact and the
// agent's stands beside it.
import type { AgentFact } from '~/utils/api-types'

const props = defineProps<{ agent: AgentFact; also?: boolean }>()
const { t, te } = useI18n()

/** A known channel by its usual name (SSH, RDP); a new one as the core sent it. */
const channel = computed(() => (te(`knowledge.channel.${props.agent.channel}`) ? t(`knowledge.channel.${props.agent.channel}`) : props.agent.channel))
/** A fact the person wrote in the window has the author `user:<label>`. */
const byPerson = computed(() => props.agent.author.startsWith('user:'))
/** The author is `<cli>:<conversation>`: the program by its name, the conversation as an identifier to copy. */
const author = computed(() => {
  const at = props.agent.author.indexOf(':')
  const cli = at === -1 ? props.agent.author : props.agent.author.slice(0, at)
  const conversation = at === -1 ? '' : props.agent.author.slice(at + 1)
  return { cli: te(`knowledge.agentCli.${cli}`) ? t(`knowledge.agentCli.${cli}`) : cli, conversation }
})
</script>

<template>
  <div class="agent-source" data-agent-fact :data-channel="agent.channel">
    <span class="state-text"><AppIcon name="user" /><span>{{ byPerson ? (also ? t('knowledge.personAlso') : t('knowledge.personRecorded')) : also ? t('knowledge.agentAlso') : t('knowledge.agentRecorded') }}</span></span>
    <span class="cell-sub">
      {{ t('knowledge.agentChannel', { channel }) }}<template v-if="agent.session">, {{ t('knowledge.agentSession') }} <code dir="ltr"><PlainText :text="agent.session" /></code></template>
    </span>
    <details class="disclosure">
      <summary>{{ t('knowledge.agentDetails') }}</summary>
      <dl class="agent-details">
        <dt>{{ t('knowledge.basis') }}</dt>
        <dd><FactValue :value="agent.basis" /></dd>
        <dt>{{ t('knowledge.agentAuthor') }}</dt>
        <dd>
          <span class="cell-lines">
            <span>{{ author.cli }}</span>
            <CopyValue v-if="author.conversation" :value="author.conversation" :what="t('knowledge.conversationWhat')" short width="12rem" />
          </span>
        </dd>
        <dt>{{ t('knowledge.agentRecordedAt') }}</dt>
        <dd><TimeUtc :value="agent.recorded_at" minutes /></dd>
        <dt>{{ t('knowledge.agentCore') }}</dt>
        <dd><NamedRef :value="agent.device" :what="t('common.deviceId')" /></dd>
        <dt>{{ t('common.uploadedBy') }}</dt>
        <dd><NamedRef :value="agent.uploaded_by" :what="t('common.userId')" /></dd>
      </dl>
    </details>
  </div>
</template>
