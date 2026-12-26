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
/** An agent, the person whose device sent it, or something passed on for somebody else. */
const author = computed(() => authorOf(props.agent.author))
</script>

<template>
  <div class="agent-source" data-agent-fact :data-channel="agent.channel">
    <span class="state-text"><AppIcon name="user" /><span>{{ also ? t(`knowledge.alsoRecordedBy.${author.kind}`) : t(`knowledge.recordedBy.${author.kind}`) }}</span></span>
    <span class="cell-sub">
      <PlainText :text="t('knowledge.agentChannel', { channel })" /><template v-if="agent.session">, {{ t('knowledge.agentSession') }} <code dir="ltr"><PlainText :text="agent.session" /></code></template>
    </span>
    <details class="disclosure">
      <summary>{{ t('knowledge.agentDetails') }}</summary>
      <dl class="agent-details">
        <dt>{{ t('knowledge.basis') }}</dt>
        <dd><CommandText v-if="agent.basis" :text="agent.basis" prose /><NoValue v-else /></dd>
        <dt>{{ t('knowledge.agentAuthor') }}</dt>
        <dd>
          <span class="cell-lines">
            <AuthorName :author="agent.author" :uploaded-by="agent.uploaded_by" />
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
