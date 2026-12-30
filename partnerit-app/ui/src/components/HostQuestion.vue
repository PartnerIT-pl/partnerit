<script setup lang="ts">
// "Is this the same machine?" (host-questions.ts) in the session's card and on the page of the host it names. What the
// session shows and what is known stand under each other, fact by fact, since the person decides by the difference; with
// several known hosts each is a choice with its own facts. Each answer says what follows from it. Neither is the
// recommended one: the window does not know, and a wrong "the same" mixes two machines' records.
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { coreTag } from '../cores'
import { answerHostQuestion, hostQuestionKey, hostQuestions, type HostAnswer, type HostCandidate, type HostQuestion } from '../host-questions'
import { hostRow } from '../kb'
import { kbErrorText } from '../kb-text'
import { addressWaits, addressWords } from '../waiting-addresses'
import { announce } from '../notify'
import { watchCard } from '../scroll-ends'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'

const props = defineProps<{
  q: HostQuestion
  place: 'panel' | 'page'
  /** On a host's page: this question's line stands at the view's lower edge. Of several questions the page picks one. */
  leads?: boolean
}>()
/** Whether the question waits under the view's lower edge. */
const emit = defineEmits<{ below: [is: boolean] }>()
const { t, te } = useI18n()
const key = computed(() => hostQuestionKey(props.q))
const id = computed(() => `host-question-${props.place}-${key.value}`.replace(/[^a-zA-Z0-9_-]/g, '-'))
const several = computed(() => props.q.kind === 'ambiguous')
const known = computed(() => props.q.candidates[0])
const chosen = ref('')
const missing = ref(false)
const busy = computed(() => hostQuestions.sending !== null)
const problem = computed(() => (hostQuestions.problems[key.value] ? kbErrorText(t, te, hostQuestions.problems[key.value]!) : null))
const nameOf = (c: HostCandidate) => c.name ?? c.machine_name ?? c.addresses[0] ?? c.short_id
/** The machine name under which the host is known, with the name a person gave it when that is another one. */
const namesOf = (c: HostCandidate) => (c.machine_name && c.name && c.name !== c.machine_name ? t('hostQuestion.named', { name: c.name, machine: c.machine_name }) : nameOf(c))
const list = (items: string[]) => items.join(', ')
/** A changed key: the machine has the name and the address of the host, so each is said once; the keys are what differs. The new
 *  ones are those "the same machine" adds to the host. A host may be known by an SSH key and by an RDP certificate: only the
 *  kind the session showed is compared, and the record may have none of it yet (`first`). */
const keys = computed(() => {
  if (props.q.kind !== 'key_changed') return null
  const shown = props.q.reported.fingerprints ?? []
  const all = known.value?.fingerprints ?? []
  const kind = shown[0]?.kind
  const had = kind ? all.filter((f) => f.kind === kind) : all
  const what = kind === 'rdp-certificate' ? 'certificate' : 'key'
  return {
    what,
    first: all.length > 0 && !had.length,
    rows: [
      { id: 'new', label: `${what}New`, list: shown },
      { id: 'known', label: `${what}Known`, list: had },
    ],
  }
})
/** Which sentences say it: `key_changed`, `certificate_changed`, `key_first`, `certificate_first`, or the kind of the question. */
const wording = computed(() => (keys.value ? `${keys.value.what}_${keys.value.first ? 'first' : 'changed'}` : props.q.kind))
const sameName = computed(() => Boolean(keys.value && known.value?.machine_name && known.value.machine_name === props.q.reported.machine_name))
const sameAddress = computed(() => Boolean(keys.value && known.value?.addresses.includes(props.q.reported.address) && !addressWaits(hostRow(known.value.host_id), props.q.reported.address)))
/** What the answer is about: when a reading brings other facts, the buttons wait again. */
const facts = computed(() => JSON.stringify([props.q.kind, props.q.reported, props.q.candidates]))
const box = ref<HTMLElement | null>(null)
let stopCard: (() => void) | null = null
/** On the host's page the question can be under the view's lower edge (a small window, a large text): the view then says so in
 *  a line at that edge, which leads to it. Not once the person has scrolled past it. */
const page = ref<HTMLElement | null>(null)
let sight: IntersectionObserver | null = null
onMounted(() => {
  const card = box.value!.querySelector<HTMLElement>('.handover-card')!
  stopCard = watchCard(card)
  page.value = props.place === 'page' ? box.value!.closest<HTMLElement>('.main-view') : null
  if (!page.value || typeof IntersectionObserver !== 'function') return
  sight = new IntersectionObserver((seen) => {
    const last = seen.at(-1)!
    const view = page.value!.getBoundingClientRect()
    emit('below', !last.isIntersecting && view.height > 0 && last.boundingClientRect.bottom > view.bottom)
  })
  sight.observe(card.querySelector('.actions')!)
})
onBeforeUnmount(() => {
  stopCard?.()
  sight?.disconnect()
  emit('below', false)
})
function goTo(): void {
  if (page.value) page.value.scrollTop = page.value.scrollHeight
  box.value?.scrollIntoView({ block: 'start' })
  box.value?.focus({ preventScroll: true })
}

async function answer(how: HostAnswer): Promise<void> {
  const host = how === 'this_one' ? chosen.value : (known.value?.host_id ?? '')
  missing.value = how === 'this_one' && !chosen.value
  if (missing.value) {
    box.value?.querySelector<HTMLInputElement>('input[type=radio]')?.focus()
    return
  }
  // The question leaves with its buttons: the keyboard stays at its card, or at the page's heading.
  const { protocol: kind, session: name } = props.q
  const { place } = props
  const near = () =>
    place === 'page'
      ? document.querySelector<HTMLElement>('#kb-detail-title')
      : [...document.querySelectorAll<HTMLElement>('[data-testid=session-row]')].find((r) => r.dataset.kind === kind && r.dataset.name === name)?.querySelector<HTMLElement>('.session-actions button')
  if (await answerHostQuestion(props.q, host, how)) {
    announce(t('hostQuestion.done'))
    requestAnimationFrame(() => {
      if (document.activeElement && document.activeElement !== document.body) return
      near()?.focus()
    })
  }
}
</script>

<template>
  <section ref="box" class="handover handover-panel host-question" :tabindex="place === 'page' ? -1 : undefined" :aria-labelledby="`${id}-title`" data-testid="host-question" :data-place="place" :data-kind="q.kind">
    <div class="handover-card">
      <component :is="place === 'panel' ? 'h5' : 'h4'" :id="`${id}-title`" class="handover-title"><Icon name="question" /><span>{{ t('hostQuestion.title') }}</span></component>
      <p v-if="place === 'page'" class="muted handover-where"><PlainText :text="t('hostQuestion.session', { session: q.session, target: q.target })" /><template v-if="coreTag(t, q.core)">{{ ' ' }}<span data-testid="host-question-core">{{ t('cores.tag.line', { core: coreTag(t, q.core) }) }}</span></template></p>
      <p>{{ t(`hostQuestion.why.${wording}`) }}</p>
      <p v-if="q.kind === 'key_changed'" class="message" data-tone="warning" data-testid="host-question-warning"><Icon name="alert" /><span>{{ t(`hostQuestion.other.${wording}`) }}</span></p>
      <!-- The two values of a fact stand under each other from the same edge: one differing letter is seen at once. -->
      <table v-if="!several && known" class="host-question-facts">
        <tbody v-if="sameName">
          <tr>
            <th scope="row" colspan="2">{{ t('hostQuestion.name') }}</th>
            <td data-testid="host-question-known"><PlainText :text="namesOf(known)" /></td>
          </tr>
        </tbody>
        <tbody v-else>
          <tr>
            <th scope="rowgroup" rowspan="2">{{ t('hostQuestion.name') }}</th>
            <th scope="row">{{ t('hostQuestion.now') }}</th>
            <td data-testid="host-question-reported"><PlainText :text="q.reported.machine_name ?? t('hostQuestion.noName')" /></td>
          </tr>
          <tr>
            <th scope="row">{{ t('hostQuestion.known') }}</th>
            <td data-testid="host-question-known"><PlainText :text="namesOf(known)" /></td>
          </tr>
        </tbody>
        <tbody v-if="sameAddress">
          <tr>
            <th scope="row" colspan="2">{{ t('hostQuestion.address') }}</th>
            <td><PlainText :text="q.reported.address" /></td>
          </tr>
        </tbody>
        <tbody v-else>
          <tr>
            <th scope="rowgroup" rowspan="2">{{ t('hostQuestion.address') }}</th>
            <th scope="row">{{ t('hostQuestion.now') }}</th>
            <td><PlainText :text="q.reported.address" /></td>
          </tr>
          <tr>
            <th scope="row">{{ t('hostQuestion.known') }}</th>
            <td><span v-for="a in known.addresses" :key="a" class="host-question-address"><PlainText :text="addressWords(t, known.host_id, a)" /></span><template v-if="!known.addresses.length">–</template></td>
          </tr>
        </tbody>
        <tbody v-for="k in keys?.rows ?? []" :key="k.id">
          <tr>
            <th scope="row" colspan="2">{{ t(`hostQuestion.${k.label}`) }}</th>
            <td :data-testid="`host-question-key-${k.id}`"><span v-for="f in k.list" :key="f.value" class="host-question-key"><code><PlainText :text="f.value" /></code> <PlainText :text="`(${f.algorithm})`" /></span><template v-if="!k.list.length">{{ k.id === 'known' && keys?.first ? t('hostQuestion.noneKnown') : '–' }}</template></td>
          </tr>
        </tbody>
        <tbody>
          <tr>
            <th scope="row" :colspan="keys ? 2 : undefined">{{ t('hostQuestion.systems') }}</th>
            <th v-if="!keys" scope="row">{{ t('hostQuestion.known') }}</th>
            <td data-testid="host-question-systems"><PlainText :text="list(known.systems) || t('hostQuestion.noSystem')" /></td>
          </tr>
        </tbody>
      </table>
      <template v-else>
        <p><PlainText :text="t('hostQuestion.nowLine', { name: q.reported.machine_name ?? t('hostQuestion.noName'), address: q.reported.address })" /></p>
        <fieldset class="choice-list" :aria-describedby="missing ? `${id}-missing` : undefined">
          <legend>{{ t('hostQuestion.which') }}</legend>
          <label v-for="c in q.candidates" :key="c.host_id" class="choice" data-testid="host-question-candidate" :data-id="c.host_id">
            <input v-model="chosen" type="radio" :name="`${id}-which`" :value="c.host_id" @change="missing = false" />
            <span class="choice-text">
              <span><PlainText :text="namesOf(c)" /></span>
              <span class="muted choice-detail"><PlainText :text="`${list(c.addresses.map((a) => addressWords(t, c.host_id, a)))} · ${list(c.systems) || t('hostQuestion.noSystem')}`" /></span>
            </span>
          </label>
          <p v-if="missing" :id="`${id}-missing`" class="field-error" role="alert"><Icon name="alert" />{{ t('hostQuestion.choose') }}</p>
        </fieldset>
      </template>
      <p class="muted">{{ t('hostQuestion.until') }}</p>
      <p v-if="problem" class="message" data-tone="warning" role="alert" data-testid="host-question-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <!-- What each answer means comes before the answers, which stay in view while the question scrolls under them. -->
      <dl class="host-question-means">
        <div>
          <dt>{{ t(several ? 'hostQuestion.thisOne' : 'hostQuestion.same') }}</dt>
          <dd :id="`${id}-same`">{{ t(`hostQuestion.means.${wording}`) }}</dd>
        </div>
        <div>
          <dt>{{ t('hostQuestion.another') }}</dt>
          <dd :id="`${id}-another`">{{ t('hostQuestion.means.another') }}</dd>
        </div>
      </dl>
      <div class="actions">
        <ApproveButton class="btn" :busy="busy" :aria-describedby="`${id}-same`" :after="facts" data-testid="host-question-same" @approve="answer(several ? 'this_one' : 'same_machine')">{{ t(several ? 'hostQuestion.thisOne' : 'hostQuestion.same') }}</ApproveButton>
        <ApproveButton class="btn" follows :busy="busy" :aria-describedby="`${id}-another`" :after="facts" data-testid="host-question-another" @approve="answer('another_machine')">{{ t('hostQuestion.another') }}</ApproveButton>
      </div>
    </div>
    <Teleport v-if="page && leads" :to="page">
      <button type="button" class="btn host-question-below" data-testid="host-question-below" @click="goTo()"><Icon name="question" />{{ t('hostQuestion.title') }}<Icon name="chevronDown" /></button>
    </Teleport>
  </section>
</template>
