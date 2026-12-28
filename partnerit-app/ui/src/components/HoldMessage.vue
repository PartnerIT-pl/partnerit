<script setup lang="ts">
// A message to an agent that was not sent, because a value in it looks like a secret (crates/services/src/secret_prompts.rs), as an
// entry of the approval panel: the card, the buttons and their order are those of a held command (ApprovalPanel.vue), which
// also has the focus rule and the answers. It differs in what it says: the message is the person's own, nothing waits for the
// answer and nothing answers by itself, so there is no time left; and approving sends nothing, it lets the values pass when the
// person sends the message again. The text of the message is never here: the lines around a value come as for a command
// (HoldSecret.vue).
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { SecretQuestion } from '../api'
import { coreTag } from '../cores'
import { goTo } from '../tab-moves'
import { countForm } from '../count-form'
import { vCard } from '../scroll-ends'
import { messageAgent, messageKey, placeOf, showAgent } from '../held-messages'
import HoldSecret from './HoldSecret.vue'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'
import StatusBadge from './ui/StatusBadge.vue'

/** `after`: the entries above this one, whose going moves its buttons. */
const props = defineProps<{ q: SecretQuestion; after: string }>()
const emit = defineEmits<{ answer: [choice: 'allow' | 'keep_blocked'] }>()
const { t, te } = useI18n()

const id = computed(() => `hold-${messageKey(props.q).replace(/[^A-Za-z0-9_-]/g, '_')}`)
const kindOf = (type: string) => t(te(`registry.report.secrets.kinds.${type}`) ? `registry.report.secrets.kinds.${type}` : 'approvals.message.secret')
/** The entry that sums up the secrets behind the hundredth has no lines of its own. */
const single = computed(() => props.q.secrets.filter((s) => !s.more_secrets))
const more = computed(() => props.q.secrets.reduce((n, s) => n + (s.more_secrets ?? 0), 0))
const many = computed(() => single.value.length + more.value > 1)
const place = computed(() => placeOf(props.q))
</script>

<template>
  <article v-card class="entry hold hold-message" data-testid="hold-message" :data-id="messageKey(q)" :data-core="q.core" :aria-labelledby="`${id}-what`">
    <div class="entry-line">
      <StatusBadge tone="warning" icon="shield" class="hold-mark">{{ t('approvals.message.held') }}</StatusBadge>
    </div>
    <p :id="`${id}-what`" class="hold-message-title">{{ t('approvals.message.title') }}</p>
    <div class="hold-where hold-agent-line">
      <Icon name="agent" />
      <span class="hold-agent" data-testid="hold-message-agent"><PlainText :text="messageAgent(t, q)" /></span>
      <button v-if="place?.tab" type="button" class="btn btn-sm" data-testid="hold-message-show" @click="showAgent(place.tab)">{{ t('prompt.toast.showTab') }}</button>
      <button v-else-if="place?.away" type="button" class="btn btn-sm" data-testid="hold-message-window" @click="goTo(place.away)">{{ t('tabWindow.showWindow') }}</button>
    </div>
    <p v-if="coreTag(t, q.core)" class="hold-where" :data-core="q.core"><Icon name="server" /><span>{{ t('cores.tag.line', { core: coreTag(t, q.core) }) }}</span></p>
    <p data-testid="hold-message-what">{{ t('approvals.message.what') }}</p>
    <HoldSecret v-for="s in single" :key="s.incident_id" :incident="s.incident_id" :core="q.core" answerable>
      <span><strong>{{ kindOf(s.secret_type) }}</strong> · {{ t('incidents.col.rule') }}: <code class="hold-message-rule">{{ s.rule }}</code></span>
    </HoldSecret>
    <p v-if="more" class="muted" data-testid="hold-message-more">{{ t(`approvals.message.more.${countForm(more)}`, { n: more }) }}</p>
    <p class="hold-label">{{ t('approvals.message.then') }}</p>
    <dl class="hold-message-then" data-testid="hold-message-then">
      <dt>{{ t('approvals.approve') }}</dt><dd>{{ t(`approvals.message.${many ? 'approveMany' : 'approve'}`) }}</dd>
      <dt>{{ t('approvals.cancel') }}</dt><dd>{{ t('approvals.message.cancel') }}</dd>
    </dl>
    <div class="hold-decision">
      <p class="hold-summary" aria-hidden="true">{{ t('approvals.message.summary') }}</p>
      <div class="actions hold-actions">
        <button type="button" class="btn" data-testid="hold-message-cancel" @click="emit('answer', 'keep_blocked')"><Icon name="x" />{{ t('approvals.cancel') }}</button>
        <ApproveButton class="btn btn-danger" :after="`${after} ${messageKey(q)}`" data-testid="hold-message-approve" @approve="emit('answer', 'allow')"><Icon name="check" />{{ t('approvals.approve') }}</ApproveButton>
      </div>
    </div>
  </article>
</template>
