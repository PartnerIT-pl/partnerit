<script setup lang="ts">
// What was found, for the person who decides: which tool did what with which file or command, and the lines around the
// value. The question it answers is "is this a real password, and which one?".
//
// The original lines hold the secret. They are asked for only while the incident is open and its place is on the screen
// (the core writes "the person looked" into the audit log, once per incident), and they live in this component alone: not
// in a store, not in an error's text. They go when the incident is decided, the view closes, the login ends, another core
// comes into use or the row goes. Without them the same place has the redacted lines and one sentence that says why.
import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, type Incident, type IncidentEvidence } from '../api'
import { pieces } from '../excerpt-lines'
import { beforeRun, didWords, isUnchecked } from '../incident-text'
import IncidentExcerpt from './IncidentExcerpt.vue'
import Icon from './ui/Icon.vue'

const props = defineProps<{ incident: Incident; /** The view is open, so a place on the screen is in front of the person. */ shown: boolean }>()
const { t, te } = useI18n()

// ---- the original, while it may be shown

const original = shallowRef<Extract<IncidentEvidence, { state: 'available' }> | null>(null)
/** Why there is no original; `failed` when the core gave no answer (a lost link, a core that does not know the question). */
const gone = ref<string | null>(null)
const open = computed(() => props.incident.state.state === 'open')
const place = ref<HTMLElement | null>(null)
let visible = false
let asked = 0

function forget(): void {
  asked += 1
  asking = false
  original.value = null
  gone.value = null
}

let asking = false
async function ask(): Promise<void> {
  if (!visible || !props.shown || !open.value || document.hidden || asking || original.value || (gone.value && gone.value !== 'failed')) return
  const mine = ++asked
  asking = true
  try {
    const answer = await api.incidentEvidence(props.incident.id)
    if (mine !== asked) return
    if (answer.state === 'available') {
      original.value = answer
      gone.value = null
    } else gone.value = answer.reason
  } catch {
    // Not the error's text: nothing of this answer may go further than this component.
    if (mine === asked) gone.value = 'failed'
  } finally {
    if (mine === asked) asking = false
  }
}

let observer: IntersectionObserver | null = null
const onVisibility = () => void ask()
onMounted(() => {
  // A first line of it at least, not its edge.
  observer = new IntersectionObserver(
    (entries) => {
      visible = entries[entries.length - 1].isIntersecting
      void ask()
    },
    { rootMargin: '-24px 0px' },
  )
  if (place.value) observer.observe(place.value)
  document.addEventListener('visibilitychange', onVisibility)
})
onBeforeUnmount(() => {
  observer?.disconnect()
  document.removeEventListener('visibilitychange', onVisibility)
  forget()
})
watch(
  // Separate sources: the list is read again often, with the same incident in a new object.
  [() => props.incident.id, open, () => props.shown],
  () => {
    forget()
    void ask()
  },
)

// ---- what is drawn

const lines = computed(() => {
  const o = original.value
  if (o) return { text: o.excerpt, mark: o.value, firstLine: o.first_line, cutStart: o.cut_start, cutEnd: o.cut_end, redacted: false }
  const e = props.incident.excerpt
  return e ? { text: e.text, mark: e.marker, firstLine: e.first_line, cutStart: e.cut_start, cutEnd: e.cut_end, redacted: true } : null
})

const did = computed(() => didWords(t, props.incident))
/** Not when the lines under the sentence are the command itself. */
const subject = computed(() => {
  const i = props.incident
  return i.subject && !(i.subject.kind === 'command' && beforeRun(i) && lines.value) ? pieces(i.subject.text) : null
})

const word = (group: string, code: string) => t(`incidents.${group}.${te(`incidents.${group}.${code}`) ? code : 'other'}`)
/** The one sentence under the lines: what is not there and why, or what the marked part is when that is not plain. */
const note = computed(() => {
  const o = original.value
  if (o) return !o.value ? t('incidents.excerpt.noPlace') : o.value_cut ? t('incidents.excerpt.valueCut') : ''
  if (isUnchecked(props.incident)) return ''
  if (!lines.value) {
    const why = props.incident.excerpt_missing
    // Until the core answers, the original can still come.
    if (open.value && !gone.value) return ''
    return why ? word('missing', why) : t('incidents.missing.old')
  }
  if (!open.value) return word('gone', 'decided')
  return gone.value ? word('gone', gone.value) : ''
})
</script>

<template>
  <div ref="place" class="incident-evidence" data-testid="incident-evidence" :data-state="original ? 'original' : lines ? 'redacted' : 'none'" :data-gone="gone ?? undefined">
    <p v-if="did" class="incident-did" data-testid="incident-did">
      {{ did }}<template v-if="subject">{{ ' ' }}<code dir="ltr"><template v-for="(x, k) in subject" :key="k"><span v-if="x.code" class="unseen">{{ x.text }}</span><template v-else>{{ x.text }}</template></template></code></template>
    </p>
    <IncidentExcerpt v-if="lines" v-bind="lines" />
    <p v-if="note" class="incident-note" data-testid="incident-note"><Icon name="info" /><span>{{ note }}</span></p>
  </div>
</template>
