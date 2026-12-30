<script setup lang="ts">
// An agent asks for the person's session (`session_request`, design `direct-connect.md` 7.2 and 15; owner's decisions 3
// and 7). Shown where the session is: over the top of the terminal (which keeps its size), above the view of a desktop
// or a page (covering none of its controls), and in the session's row of the Sessions panel. It is
// never a modal that opens by itself and it never takes the keyboard by itself: the person may be typing in that very
// session. A notification, a mark on the tab and the Sessions button say it is there; when the person goes to it (the
// notification's Answer), Refuse has the keyboard, so Enter or Space there refuses.
// It says who asks (the CLI and its tab, the conversation's short id), which session (protocol, name, target, core),
// what the agent will get (the question's `inherits`: for a shell the account, also after su or sudo, the directory,
// running programs and a forwarded SSH agent; for a desktop the screen, mouse and keyboard; for a page the page as it
// is, logged in), and the agent's purpose quoted as the agent's own words, never as the application's statement.
// When the protocol has lines to share (`share_lines_max` above 0) the person may let the agent see the last lines of
// output: none by default whatever the agent asked (owner's decision 7); secrets are hidden. When the login ended without a shell
// (a menu, as on pfSense), the agent gets no picture of what is on the screen: the question says so and points at that choice.
// The core answers at once. A grant it could not carry out (text on the command line, a running program, a shell the
// agents' tools cannot drive) ends the question as `not_ready`, said in a notification with the reason
// (person-sessions.ts); an error of the answer itself (the question already closed) is said under the question.
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { coreTag } from '../cores'
import { withdraw } from '../notify'
import { side, view } from '../panels'
import { services, sessionOf } from '../services'
import { namedWithAddress } from '../session-title'
import { answerQuestion, handover, questionKey, type HandoverQuestion } from '../person-sessions'
import { watchCard } from '../scroll-ends'
import { errorText } from '../text'
import { focusActiveTerminal, shownKeys } from '../workspace'
import { askerWords } from '../person-text'
import ApproveButton from './ui/ApproveButton.vue'
import AgentText from './ui/AgentText.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'
import TimeLeft from './ui/TimeLeft.vue'
import OutsideHosts from './OutsideHosts.vue'

const props = defineProps<{ q: HandoverQuestion; place: 'tab' | 'panel' }>()
const { t, te } = useI18n()
const refuse = ref<HTMLButtonElement | null>(null)
const key = computed(() => questionKey(props.q))
const id = computed(() => `handover-${props.place}-${props.q.core ?? ''}-${props.q.id}`.replace(/[^a-zA-Z0-9_-]/g, '-'))
const SHARE = [0, 20, 50, 200]
const share = ref(0)
/** The lines the person may share: the usual steps and the agent's own number, never above the core's limit. */
const shareChoices = computed(() => {
  const max = props.q.share_lines_max
  const asked = Math.min(props.q.share_lines_asked, max)
  const steps = SHARE.filter((n) => n <= max)
  return asked && !steps.includes(asked) ? [...steps, asked].sort((a, b) => a - b) : steps
})
const sending = computed(() => handover.sending.includes(key.value))
const problem = computed(() => {
  const e = handover.problems[key.value]
  return e ? errorText(t, te, e) : null
})

/** The agent in words, always with its conversation's short id. */
const agent = computed(() => askerWords(t, props.q.asker, props.q.core))
const where = computed(() => {
  const tag = coreTag(t, props.q.core)
  return [t(`sessions.kind.${props.q.protocol}`), props.q.target, tag ? t('cores.tag.line', { core: tag }) : null].filter(Boolean).join(' · ')
})
/** The session as its card and its tab name it. */
const row = computed(() => sessionOf(props.q.session, props.q.protocol, props.q.core ?? null))
const session = computed(() => namedWithAddress(props.q.session, row.value, services.sessions))
const unseen = computed(() => (row.value?.no_shell ? t(row.value.no_shell_shows === 'program' ? 'person.question.shareMenu' : 'person.question.shareNoShell') : null))
/** A console is a terminal of a device, for which the question's `inherits` has no word of its own. */
const gets = computed(() => (props.q.protocol === 'console' ? t('console.handover.gets') : te(`person.question.gets.${props.q.inherits}`) ? t(`person.question.gets.${props.q.inherits}`) : t('person.question.gets.shell')))

function takeFocus(): void {
  if (handover.focusKey !== key.value) return
  // Only the visible copy takes it (the tab's copy, or the panel's when no tab shows the session).
  void nextTick(() =>
    requestAnimationFrame(() => {
      const el = refuse.value
      if (!el || !el.getClientRects().length) return
      handover.focusKey = null
      // Without a scroll of its own: the row of buttons stays in view in the card, and the question is read from its
      // start, not from where the button would pull it.
      el.focus({ preventScroll: true })
      const card = el.closest<HTMLElement>('.handover-card')
      if (card) card.scrollTop = 0
      if (props.place === 'panel') box.value?.scrollIntoView({ block: 'start' })
    }),
  )
}
onMounted(takeFocus)
watch(() => handover.focusKey, takeFocus)

// The question leaves once it is answered (or closed): the keyboard it had goes back to the session on a tab, and to
// the session's row in the panel, instead of being lost with the buttons.
const box = ref<HTMLElement | null>(null)
onBeforeUnmount(() => {
  if (!box.value?.contains(document.activeElement)) return
  const { place, q } = props
  requestAnimationFrame(() => {
    if (document.activeElement && document.activeElement !== document.body) return
    if (place === 'tab') return focusActiveTerminal()
    const row = [...document.querySelectorAll<HTMLElement>('[data-testid=session-row]')].find((r) => r.dataset.name === q.session && r.dataset.kind === q.protocol)
    row?.querySelector<HTMLElement>('button')?.focus()
  })
})

// Its notification goes once the question itself is on screen, as the notifications of held commands go when their
// panel opens: the same question is not asked twice. On screen means that its heading is whole and nothing lies over it
// (a full view, or the side panel of a small window), so a question further down the Sessions panel keeps its
// notification until the person scrolls to it.
let sight: IntersectionObserver | null = null
function onScreen(): void {
  const r = heading()?.getBoundingClientRect()
  if (!r?.width) return
  const at = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)
  // In a small window it is the notification itself that lies over the heading.
  if (at && (box.value?.contains(at) || at.closest('[data-testid=toast-handover]'))) withdraw(`handover-${key.value}`)
}
const heading = () => box.value?.querySelector('.handover-title')
onMounted(() => {
  if (typeof IntersectionObserver !== 'function') return
  sight = new IntersectionObserver((seen) => {
    if (seen.some((e) => e.isIntersecting)) onScreen()
  }, { threshold: 0.99 })
  sight.observe(heading()!)
})
onBeforeUnmount(() => sight?.disconnect())
let stopCard: (() => void) | null = null
onMounted(() => (stopCard = watchCard(box.value!.querySelector<HTMLElement>('.handover-card')!)))
onBeforeUnmount(() => stopCard?.())
watch(() => [side(), view(), shownKeys.value.join()], () => requestAnimationFrame(onScreen), { flush: 'post' })

const answer = (choice: 'grant' | 'refuse') => void answerQuestion(props.q, choice, props.q.share_lines_max > 0 ? share.value : 0)
</script>

<template>
  <section ref="box" class="handover" :class="`handover-${place}`" :aria-labelledby="`${id}-title`" :aria-describedby="`${id}-gets`" data-testid="handover" :data-place="place" :data-protocol="q.protocol" :data-session="q.session">
    <div class="handover-card">
      <component :is="place === 'panel' ? 'h5' : 'h3'" :id="`${id}-title`" class="handover-title"><Icon name="agent" /><span><PlainText :text="t('person.question.title', { agent, session })" /></span></component>
      <p class="muted handover-where" data-testid="handover-where">{{ where }}</p>
      <p :id="`${id}-gets`" class="handover-gets" data-testid="handover-gets">{{ gets }}</p>
      <!-- The host is outside the agent's workspace: the same answer allows the host as well, and the person reads that. -->
      <template v-if="q.outside">
        <OutsideHosts :of="q.outside" />
        <p class="handover-gets" data-testid="handover-outside">{{ t('workspaces.ask.handover') }}</p>
      </template>
      <!-- The agent's own words come after what the window says about the answer, in a box of their own height. -->
      <div v-if="q.purpose" class="handover-purpose">
        <p class="handover-label">{{ t('person.question.purpose') }}</p>
        <blockquote class="handover-quote" data-testid="handover-purpose"><AgentText :text="q.purpose" :label="t('person.question.purpose')" /></blockquote>
      </div>
      <p v-if="unseen && q.share_lines_max > 0" :id="`${id}-unseen`" class="message" data-tone="info" data-testid="handover-unseen"><Icon name="info" /><span>{{ unseen }}</span></p>
      <FormField
        v-if="q.share_lines_max > 0"
        :id="`${id}-share`"
        v-slot="{ describedby }"
        :label="t('person.question.share')"
        :hint="q.share_lines_asked ? t('person.question.shareAsked', { n: q.share_lines_asked }) : null"
        :note="t('person.question.shareHint')"
      >
        <span class="select-wrap">
          <select :id="`${id}-share`" v-model.number="share" class="input" :aria-describedby="[unseen && `${id}-unseen`, describedby].filter(Boolean).join(' ')" data-testid="handover-share">
            <option v-for="n in shareChoices" :key="n" :value="n">{{ n ? t('person.question.shareLines', { n }) : t('person.question.shareNone') }}</option>
          </select>
          <Icon name="chevronDown" />
        </span>
      </FormField>
      <p v-if="problem" class="message" data-tone="warning" role="alert" data-testid="handover-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <div class="actions">
        <TimeLeft :until="q.until" label="approvals.timeLeft" testid="handover-time" />
        <button ref="refuse" type="button" class="btn" :aria-disabled="sending" data-testid="handover-refuse" @click="answer('refuse')"><Icon name="x" />{{ t('person.question.refuse') }}</button>
        <ApproveButton class="btn" :busy="sending" :after="key" data-testid="handover-grant" @approve="answer('grant')"><Icon name="agent" />{{ t('person.question.grant') }}</ApproveButton>
      </div>
    </div>
  </section>
</template>
