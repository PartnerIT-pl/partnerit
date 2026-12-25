<script setup lang="ts">
// The button that carries out what a dialog or a card asks about: it approves something an agent, a page or another machine
// asked for, or does something that cannot be taken back. Two rules, for every such button:
//   - what it decides about has been in view first (reached.ts). Until then it says "Show the rest" and shows it;
//   - it waits for a moment before it takes a click or a key (settle.ts), and a key held down never presses it. The person's
//     own action (`own`: they opened the question themselves) waits only after it has shown something, so a double click on
//     "Show the rest" decides nothing.
// A form the person fills in (`region`) needs only its warning seen, and keeps its place when the warning comes in: it is not
// put back to its top as a question is (scroll-ends.ts, `data-decides`).
// `after` names what it approves: when that changes, it waits again. The rest (class, test id, `disabled`, `type`) is the
// button's own. Of two such buttons in one row the second one (`follows`) is not shown until everything was seen: the first
// one shows the rest for both. It emits `approve`, never a bare click; with `type="submit"` the form's own `submit` follows instead, also
// for Enter in a field.
import { computed, ref, useAttrs, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { regionOf, useReached } from '../../reached'
import { useSettled } from '../../settle'
import Icon from './Icon.vue'

defineOptions({ inheritAttrs: false })
const props = withDefaults(
  defineProps<{
    after?: string
    /** The answer is on its way. */
    busy?: boolean
    own?: boolean
    /** The button of several steps: whether it decides anything in this one. */
    when?: boolean
    /** Another button of the same row shows the rest: this one comes when there is an answer to give. */
    follows?: boolean
    /** The part of a longer form that has to be seen (a warning), instead of the whole dialog. */
    region?: () => HTMLElement | null
  }>(),
  { after: '', busy: false, own: false, when: true, follows: false, region: undefined },
)
const emit = defineEmits<{ approve: [] }>()
const { t } = useI18n()
const attrs = useAttrs()
const el = ref<HTMLButtonElement | null>(null)
const { ready, settled, restart } = useSettled(el)
const { reached, look, bring } = useReached(
  () => (!props.when ? null : props.region ? props.region() : regionOf(el.value)),
  () => props.after,
)
/** It has shown a part: from then on also the person's own action waits for the moment. */
const held = ref(false)
watch(() => props.after, restart, { flush: 'sync' })
watch(
  reached,
  (all) => {
    if (all) restart()
  },
  { flush: 'sync' },
)

const show = computed(() => props.when && !reached.value)
const waits = computed(() => !show.value && !ready.value && (!props.own || held.value))
/** The second button of a row goes while something is unseen again (other facts came in): the keyboard on it goes to the first. */
watch(
  () => show.value && props.follows,
  (gone) => {
    if (gone && el.value && document.activeElement === el.value) el.value.closest('.actions')?.querySelector<HTMLElement>('[data-decides]')?.focus()
  },
)
const off = computed(() => attrs['aria-disabled'] === true || attrs['aria-disabled'] === 'true')
const said = ref('')

function press(e: MouseEvent): void {
  if (props.busy) return e.preventDefault()
  if (props.when && !look()) {
    e.preventDefault()
    held.value = true
    bring()
    said.value = reached.value ? t('common.allShown') : ''
    return
  }
  if ((!props.own || held.value) && !settled()) return e.preventDefault()
  emit('approve')
}
defineExpose({ focus: () => el.value?.focus() })
function onKey(e: KeyboardEvent): void {
  if (e.repeat && (e.key === 'Enter' || e.key === ' ')) e.preventDefault()
}
</script>

<template>
  <button
    ref="el"
    type="button"
    v-bind="attrs"
    :hidden="(show && follows) || undefined"
    :data-decides="(when && !region) || undefined"
    :data-decides-part="(when && !!region) || undefined"
    :disabled="!show && attrs.disabled === true"
    :aria-disabled="!show && (waits || busy || off)"
    :data-settling="waits || undefined"
    :data-step="show ? 'show' : undefined"
    @click="press"
    @keydown="onKey"
  >
    <template v-if="show"><Icon name="chevronDown" />{{ t('common.showRest') }}</template>
    <slot v-else />
  </button>
  <span class="visually-hidden" role="status">{{ said }}</span>
</template>
