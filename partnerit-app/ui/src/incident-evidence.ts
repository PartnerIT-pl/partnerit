// The original lines of an open incident, for the person who decides (IncidentEvidence.vue, HoldSecret.vue). They hold the
// secret: they are asked for only while their place is on the screen (the core writes "the person looked" into the audit
// log, once per incident), and they live in the component that shows them alone: not in a store, not in an error's text.
// They go when they are no longer wanted (the incident is decided, the view closes) and when the component goes.
import { onBeforeUnmount, onMounted, ref, shallowRef, watch, type Ref } from 'vue'
import { api, type IncidentEvidence } from './api'

export function useEvidence(place: Ref<HTMLElement | null>, of: () => { id: string; core?: string; wanted: boolean }) {
  const original = shallowRef<Extract<IncidentEvidence, { state: 'available' }> | null>(null)
  /** Why there is no original; `failed` when the core gave no answer (a lost link, a core that does not know the question). */
  const gone = ref<string | null>(null)
  /** Goes up with every answer, also with the same one again. */
  const answers = ref(0)
  let visible = false
  let asked = 0
  let asking = false

  function forget(): void {
    asked += 1
    asking = false
    original.value = null
    gone.value = null
  }

  /** `again`: also when there is an answer already, which stays until the new one comes. */
  async function ask(again = false): Promise<void> {
    if (!visible || !of().wanted || document.hidden || asking) return
    if (!again && (original.value || (gone.value && gone.value !== 'failed'))) return
    const mine = ++asked
    asking = true
    let answer: IncidentEvidence | null = null
    try {
      answer = await api.incidentEvidence(of().id, of().core)
    } catch {
      // Not the error's text: nothing of this answer may go further than the component.
    }
    if (mine !== asked) return
    asking = false
    original.value = answer?.state === 'available' ? answer : null
    gone.value = answer?.state === 'available' ? null : (answer?.reason ?? 'failed')
    answers.value += 1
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
    [() => of().id, () => of().core, () => of().wanted],
    () => {
      forget()
      void ask()
    },
  )
  return { original, gone, answers, recheck: () => void ask(true) }
}
