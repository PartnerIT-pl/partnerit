<script setup lang="ts">
// An agent wants to connect to a host outside its workspace (workspace-questions.ts), in the manner of the request for
// the person's session (HandoverQuestion.vue) and with its styles: over the top of the agent's terminal, and among what
// waits in the Sessions panel. It never opens over anything by itself and never takes the keyboard by itself; when the
// person goes to it (the notification's Answer), Refuse has the keyboard.
// It says which agent asks and where it works, which hosts these are and where they belong, the address it gave, and what
// "Allow" covers: the host records listed, for every way and account, until the agent ends. Logins and the approval of
// commands stay as they are. Unanswered, the core refuses when the time is up.
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { coreTag } from '../cores'
import { side, view } from '../panels'
import { askerWords } from '../person-text'
import { watchCard } from '../scroll-ends'
import { errorText } from '../text'
import { focusActiveTerminal, shownKeys } from '../workspace'
import { answerConnectAsk, connectAsks, connectKey, withdrawConnectAsk, type ConnectQuestion } from '../workspace-questions'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'
import TimeLeft from './ui/TimeLeft.vue'
import OutsideHosts from './OutsideHosts.vue'

const props = defineProps<{ q: ConnectQuestion; place: 'tab' | 'panel' }>()
const { t, te } = useI18n()
const box = ref<HTMLElement | null>(null)
const refuse = ref<HTMLButtonElement | null>(null)
const key = computed(() => connectKey(props.q))
const id = computed(() => `connect-ask-${props.place}-${props.q.core ?? ''}-${props.q.id}`.replace(/[^a-zA-Z0-9_-]/g, '-'))
const sending = computed(() => connectAsks.sending.includes(key.value))
const problem = computed(() => (connectAsks.problems[key.value] ? errorText(t, te, connectAsks.problems[key.value]!) : null))
const protocol = computed(() => {
  const p = props.q.protocol
  if (p === 'kubernetes') return t('targets.kind.cluster')
  if (p === 'cloud') return t('targets.kind.account')
  return te(`sessions.kind.${p}`) ? t(`sessions.kind.${p}`) : p
})
/** The way: the protocol, the address as the agent gave it (it may have none), the account and the core. */
const where = computed(() => {
  const tag = coreTag(t, props.q.core)
  return [protocol.value, props.q.address, props.q.account ? t('sessions.account', { account: props.q.account }) : '', tag ? t('cores.tag.line', { core: tag }) : ''].filter(Boolean).join(' · ')
})
/** A cluster or a cloud account is known by its record before anything is sent, so there is no login and no session to close. */
const remote = computed(() => ['kubernetes', 'cloud'].includes(props.q.protocol))
const several = computed(() => props.q.hosts.length > 1)

function takeFocus(): void {
  if (connectAsks.focusKey !== key.value) return
  void nextTick(() =>
    requestAnimationFrame(() => {
      const el = refuse.value
      if (!el?.getClientRects().length) return
      connectAsks.focusKey = null
      el.focus({ preventScroll: true })
      const card = el.closest<HTMLElement>('.handover-card')
      if (card) card.scrollTop = 0
      if (props.place === 'panel') box.value?.scrollIntoView({ block: 'start' })
    }),
  )
}
onMounted(takeFocus)
watch(() => connectAsks.focusKey, takeFocus)

// The keyboard goes back to the agent, or stays in the panel, when the answered question leaves with its buttons.
onBeforeUnmount(() => {
  if (!box.value?.contains(document.activeElement)) return
  const { place } = props
  requestAnimationFrame(() => {
    if (document.activeElement && document.activeElement !== document.body) return
    if (place === 'tab') focusActiveTerminal()
    else document.querySelector<HTMLElement>('[data-testid=sessions-panel] h2, [data-testid=sessions-panel] button')?.focus()
  })
})

// Its notification goes once the question is on screen, as the hand-over's does: its heading whole, and nothing over it.
let sight: IntersectionObserver | null = null
const heading = () => box.value?.querySelector('.handover-title')
function onScreen(): void {
  const r = heading()?.getBoundingClientRect()
  if (!r?.width) return
  const at = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)
  // In a small window it is the notification itself that lies over the heading.
  if (at && (box.value?.contains(at) || at.closest('[data-testid=toast-connect-ask]'))) withdrawConnectAsk(props.q)
}
onMounted(() => {
  if (typeof IntersectionObserver !== 'function') return
  sight = new IntersectionObserver((seen) => seen.some((e) => e.isIntersecting) && onScreen(), { threshold: 0.99 })
  sight.observe(heading()!)
})
onBeforeUnmount(() => sight?.disconnect())
let stopCard: (() => void) | null = null
onMounted(() => (stopCard = watchCard(box.value!.querySelector<HTMLElement>('.handover-card')!)))
onBeforeUnmount(() => stopCard?.())
watch(() => [side(), view(), shownKeys.value.join()], () => requestAnimationFrame(onScreen), { flush: 'post' })
</script>

<template>
  <section ref="box" class="handover" :class="`handover-${place}`" :aria-labelledby="`${id}-title`" :aria-describedby="`${id}-means`" data-testid="connect-ask" :data-place="place" :data-stage="q.stage" :data-protocol="q.protocol">
    <div class="handover-card">
      <component :is="place === 'panel' ? 'h5' : 'h3'" :id="`${id}-title`" class="handover-title"><Icon name="workspace" /><span><PlainText :text="t('workspaces.ask.title', { agent: askerWords(t, { ...q.agent, workspace: null }, q.core) })" /></span></component>
      <p class="muted handover-where" data-testid="connect-ask-where">{{ where }}</p>
      <OutsideHosts :of="q" />
      <p v-if="q.stage === 'identity'" class="handover-gets" data-testid="connect-ask-identity">{{ t(remote ? 'workspaces.ask.notSent' : 'workspaces.ask.identity') }}</p>
      <p :id="`${id}-means`" class="handover-gets" data-testid="connect-ask-means">{{ t(several ? 'workspaces.ask.meansMany' : 'workspaces.ask.means') }}</p>
      <p v-if="problem" class="message" data-tone="warning" role="alert" data-testid="connect-ask-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <div class="actions">
        <TimeLeft :until="q.until" label="approvals.timeLeft" testid="connect-ask-time" />
        <button ref="refuse" type="button" class="btn" :aria-disabled="sending" data-testid="connect-ask-refuse" @click="answerConnectAsk(q, 'refuse')"><Icon name="x" />{{ t('person.question.refuse') }}</button>
        <ApproveButton class="btn" :busy="sending" :after="`${key} ${q.stage}`" data-testid="connect-ask-allow" @approve="answerConnectAsk(q, 'allow')"><Icon name="check" />{{ t(several ? 'workspaces.ask.allowMany' : 'workspaces.ask.allow') }}</ApproveButton>
      </div>
    </div>
  </section>
</template>
