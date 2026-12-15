<script setup lang="ts">
// An agent asks for the person's session (`session_request`, design `direct-connect.md` 7.2 and 15; owner's decisions 3
// and 7). Shown where the session is: over the top of the session's tab and in its row of the Sessions panel. It is
// never a modal that opens by itself and it never takes the keyboard by itself: the person may be typing in that very
// session. A notification, a mark on the tab and the Sessions button say it is there; when the person goes to it (the
// notification's Answer), Refuse has the keyboard, so Enter or Space there refuses.
// It says who asks (the CLI and its tab, the conversation's short id), which session (protocol, name, target, core),
// what the agent will get (the session as it is now: for SSH the account, also after su or sudo, the directory,
// running programs and a forwarded SSH agent; for a desktop the screen, mouse and keyboard; for a page the page as it
// is, logged in), and the agent's purpose quoted as the agent's own words, never as the application's statement.
// For SSH the person may let the agent see the last lines of output (none by default; secrets are hidden).
// A grant the core could not carry out (the terminal was not at a free prompt, text on the command line, a shell the
// application cannot drive) comes back as the answer's error, said under the question; the agent gets `not_ready`.
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { coreTag } from '../cores'
import { answerQuestion, handover, questionKey, type HandoverQuestion } from '../person-sessions'
import { errorText } from '../text'
import { holderWords } from '../person-text'
import Icon from './ui/Icon.vue'

const props = defineProps<{ q: HandoverQuestion; place: 'tab' | 'panel' }>()
const { t, te } = useI18n()
const refuse = ref<HTMLButtonElement | null>(null)
const key = computed(() => questionKey(props.q))
const id = computed(() => `handover-${props.place}-${props.q.core ?? ''}-${props.q.id}`.replace(/[^a-zA-Z0-9_-]/g, '-'))
const SHARE = [0, 20, 50, 200]
const share = ref(0)
const shareChoices = computed(() => {
  const asked = props.q.share_lines_asked
  return asked && !SHARE.includes(asked) ? [...SHARE, asked].sort((a, b) => a - b) : SHARE
})
const sending = computed(() => handover.sending.includes(key.value))
const problem = computed(() => {
  const e = handover.problems[key.value]
  if (!e) return null
  const reason = typeof e.data?.reason === 'string' ? e.data.reason : null
  return reason && te(`person.question.notReady.${reason}`) ? t(`person.question.notReady.${reason}`) : errorText(t, te, e)
})

/** The agent in words: its CLI with its tab when the tab is open, else with its conversation's short id. */
const agent = computed(() => holderWords(t, props.q.agent, props.q.core))
const where = computed(() => {
  const tag = coreTag(t, props.q.core)
  return [t(`sessions.kind.${props.q.protocol}`), props.q.target || props.q.host, tag ? t('cores.tag.line', { core: tag }) : null].filter(Boolean).join(' · ')
})

function takeFocus(): void {
  if (handover.focusKey !== key.value) return
  // Only the visible copy takes it (the tab's copy, or the panel's when no tab shows the session).
  void nextTick(() =>
    requestAnimationFrame(() => {
      const el = refuse.value
      if (!el || !el.getClientRects().length) return
      handover.focusKey = null
      el.focus()
    }),
  )
}
onMounted(takeFocus)
watch(() => handover.focusKey, takeFocus)

const answer = (choice: 'grant' | 'refuse') => void answerQuestion(props.q, choice, props.q.protocol === 'ssh' ? share.value : 0)
</script>

<template>
  <section class="handover" :class="`handover-${place}`" :aria-labelledby="`${id}-title`" :aria-describedby="`${id}-gets`" data-testid="handover" :data-place="place" :data-protocol="q.protocol" :data-session="q.session">
    <div class="handover-card">
      <component :is="place === 'panel' ? 'h4' : 'h3'" :id="`${id}-title`" class="handover-title"><Icon name="agent" /><span>{{ t('person.question.title', { agent, session: q.session }) }}</span></component>
      <p class="muted handover-where" data-testid="handover-where">{{ where }}</p>
      <div v-if="q.purpose" class="handover-purpose">
        <p class="handover-label">{{ t('person.question.purpose') }}</p>
        <blockquote class="handover-quote" data-testid="handover-purpose"><p>{{ q.purpose }}</p></blockquote>
      </div>
      <p :id="`${id}-gets`" class="handover-gets" data-testid="handover-gets">{{ t(`person.question.gets.${q.protocol}`) }}</p>
      <div v-if="q.protocol === 'ssh'" class="field handover-share">
        <label :for="`${id}-share`">{{ t('person.question.share') }}</label>
        <span class="select-wrap">
        <select :id="`${id}-share`" class="input" v-model.number="share" :aria-describedby="`${id}-share-hint`" data-testid="handover-share">
          <option v-for="n in shareChoices" :key="n" :value="n">{{ n ? t('person.question.shareLines', { n }) : t('person.question.shareNone') }}</option>
        </select>
          <Icon name="chevronDown" />
        </span>
        <p :id="`${id}-share-hint`" class="field-hint">
          {{ q.share_lines_asked ? t('person.question.shareAsked', { n: q.share_lines_asked }) : '' }} {{ t('person.question.shareHint') }}
        </p>
      </div>
      <p v-if="problem" class="message" data-tone="warning" role="alert" data-testid="handover-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <div class="actions">
        <button ref="refuse" type="button" class="btn" :aria-disabled="sending" data-testid="handover-refuse" @click="answer('refuse')"><Icon name="x" />{{ t('person.question.refuse') }}</button>
        <button type="button" class="btn btn-primary" :aria-disabled="sending" data-testid="handover-grant" @click="answer('grant')"><Icon name="agent" />{{ t('person.question.grant') }}</button>
      </div>
    </div>
  </section>
</template>
