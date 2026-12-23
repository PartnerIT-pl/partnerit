<script setup lang="ts">
// A field for several short values (identifiers such as system groups, later Azure resource groups, job-b3i6): a text
// input above the list of the values given so far. Generic: the caller gives the rule, the most values, the suggestions
// and the field's label; the words of the field itself are its own (catalogue `tokenField`).
//
// Layout: the input first, its suggestions in the flow under it while open, and the list of values under that, so the
// tab order follows the eye (input, then the list, then the next field) and the input keeps the width of every other
// field at 800 px and at 200 % text.
//
// Keyboard model:
//   input   typing a comma or a space ends a value (also in pasted text: "a, b c" gives three); Enter adds what is typed,
//           and with nothing typed it is left to the form, which submits; Backspace in an empty input removes the last
//           value; leaving the field adds what is typed, so nothing typed is lost on Save.
//   suggestions  the ARIA combobox pattern with a listbox (aria-activedescendant): it opens while typing when values
//           already known match, or on Down; Up and Down move, Enter takes the marked one, Escape closes it
//           without closing the dialog; a click takes one and the keyboard stays in the input.
//   list    one tab stop (roving.ts): Left, Right, Home and End move between the remove buttons; Enter, Space, Delete or
//           Backspace removes, and the keyboard goes to the neighbour, or back to the input after the last one.
// A value that breaks the rule is kept and marked (an icon and words, not colour alone), so the person sees which one to
// remove; the form says what the rule is (FormField's error). Repeats are dropped, with a word to the screen reader.
// Every change is announced in a polite live region of the field.
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoving } from '../../roving'
import Icon from './Icon.vue'

const props = withDefaults(
  defineProps<{
    /** The input's id; the field's <label for> points at it. */
    id: string
    modelValue: string[]
    /** The field's label, also the accessible name of the list of values. */
    label: string
    /** Values known elsewhere, offered while typing; those already given are left out. */
    suggestions?: readonly string[]
    /** What one value must match; a value that does not is marked. */
    rule?: RegExp | null
    /** The most values; more are not added, and the field says so. */
    max?: number
    /** How a typed value is written before it is added (trimmed always). */
    normalize?: ((v: string) => string) | null
    /** Values that differ only in letter case are the same value (Azure resource groups): a repeat is dropped. */
    caseless?: boolean
    describedby?: string
    invalid?: boolean
    name?: string
    /** Base of the self-test hooks: the input has it, the parts have `-item`, `-remove`, `-list`, `-option`, `-full`. */
    testid: string
  }>(),
  { suggestions: () => [], rule: null, max: Infinity, normalize: null, caseless: false, describedby: undefined, invalid: undefined, name: undefined },
)
const emit = defineEmits<{ 'update:modelValue': [values: string[]] }>()
const { t } = useI18n()

const text = ref('')
const input = ref<HTMLInputElement | null>(null)
const items = ref<HTMLElement | null>(null)
const list = ref<HTMLElement | null>(null)
const root = ref<HTMLElement | null>(null)
const open = ref(false)
const active = ref(-1)
const said = ref('')
const listId = computed(() => `${props.id}-suggestions`)
const fullId = computed(() => `${props.id}-full`)
const optionId = (i: number) => `${props.id}-option-${i}`
const full = computed(() => props.modelValue.length >= props.max)
const describedby = computed(() => [props.describedby, full.value && fullId.value].filter(Boolean).join(' ') || undefined)
const broken = (v: string) => Boolean(props.rule && !props.rule.test(v))

useRoving(items, { items: '[data-token-remove]' })


const same = (a: string, b: string) => (props.caseless ? a.toLowerCase() === b.toLowerCase() : a === b)
const given = (list: readonly string[], v: string) => list.some((x) => same(x, v))
const written = (v: string) => (props.normalize ? props.normalize(v.trim()) : v.trim())
/** The suggestions for what is typed: those starting with it first, then those containing it. */
const matches = computed(() => {
  const typed = written(text.value)
  const left = [...new Set(props.suggestions)].filter((s) => !given(props.modelValue, s))
  if (!typed) return left.slice(0, 50)
  const starts = left.filter((s) => s.startsWith(typed))
  return [...starts, ...left.filter((s) => s.includes(typed) && !s.startsWith(typed))].slice(0, 50)
})
const shown = computed(() => open.value && !full.value && matches.value.length > 0)

// In a dialog that scrolls (800 x 600, 200 % text) the opened suggestions and a new value may start under its edge or
// its buttons: they are brought into view, as little as needed.
const reveal = async (el: () => Element | null | undefined) => {
  await nextTick()
  el()?.scrollIntoView({ block: 'nearest' })
}
watch(shown, (now) => now && reveal(() => list.value))

/** A new announcement, also when its words are the same as the last one's. */
async function say(words: string): Promise<void> {
  said.value = ''
  await nextTick()
  said.value = words
}

/** Adds values in order; returns what could not be added because the field is full. */
function add(values: string[]): string[] {
  const next = [...props.modelValue]
  const added: string[] = []
  const repeated: string[] = []
  let rest: string[] = []
  for (const [i, raw] of values.entries()) {
    const v = written(raw)
    if (!v) continue
    if (given(next, v)) {
      repeated.push(v)
      continue
    }
    if (next.length >= props.max) {
      rest = values.slice(i)
      break
    }
    next.push(v)
    added.push(v)
  }
  if (added.length) {
    emit('update:modelValue', next)
    // The new value, or the field's error under it when a value broke the rule (FormField puts it after the control).
    void reveal(() => root.value?.parentElement?.querySelector(':scope > .field-error') ?? items.value?.lastElementChild)
  }
  if (rest.length) void say(t('tokenField.full', { max: props.max }))
  else if (added.length) void say(t('tokenField.added', { values: added.join(', ') }))
  else if (repeated.length) void say(t('tokenField.repeated', { value: repeated[0] }))
  return rest
}

const SEPARATOR = /[,\s]+/
function onInput(): void {
  const parts = text.value.split(SEPARATOR)
  if (parts.length > 1) {
    // Everything before the last separator is finished; the part after it is still being typed.
    const last = parts.pop() ?? ''
    const rest = add(parts)
    text.value = [...rest, last].filter(Boolean).join(', ')
  }
  open.value = Boolean(text.value.trim())
  active.value = -1
}

function commit(): void {
  if (!text.value.trim()) return
  text.value = add([text.value]).join(', ')
}

function take(i: number): void {
  const v = matches.value[i]
  if (v === undefined) return
  add([v])
  text.value = ''
  open.value = false
  active.value = -1
}

function close(): void {
  open.value = false
  active.value = -1
}

function onKey(e: KeyboardEvent): void {
  if (e.isComposing) return
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    if (!shown.value) {
      if (e.key === 'ArrowDown' && !e.altKey && matches.value.length && !full.value) {
        open.value = true
        active.value = 0
        e.preventDefault()
      }
      return
    }
    e.preventDefault()
    const n = matches.value.length
    active.value = e.key === 'ArrowDown' ? (active.value + 1) % n : (active.value - 1 + n) % n
    document.getElementById(optionId(active.value))?.scrollIntoView({ block: 'nearest' })
  } else if (e.key === 'Escape' && shown.value) {
    // The list closes; the dialog around the field stays (a prevented keydown makes no close request).
    e.preventDefault()
    e.stopPropagation()
    close()
  } else if (e.key === 'Enter') {
    if (shown.value && active.value >= 0) {
      e.preventDefault()
      take(active.value)
    } else if (text.value.trim()) {
      e.preventDefault()
      commit()
      close()
    }
  } else if (e.key === 'Backspace' && !text.value && props.modelValue.length && input.value?.selectionStart === 0) {
    e.preventDefault()
    remove(props.modelValue.length - 1, false)
  }
}

function onBlur(): void {
  commit()
  close()
}

async function remove(i: number, fromList = true): Promise<void> {
  const v = props.modelValue[i]
  if (v === undefined) return
  emit('update:modelValue', props.modelValue.filter((_, j) => j !== i))
  void say(t('tokenField.removed', { value: v }))
  if (!fromList) return
  await nextTick()
  const buttons = [...(items.value?.querySelectorAll<HTMLElement>('[data-token-remove]') ?? [])]
  const next = buttons[Math.min(i, buttons.length - 1)]
  if (next) {
    for (const b of buttons) b.tabIndex = b === next ? 0 : -1
    next.focus()
  } else input.value?.focus()
}

function onItemKey(e: KeyboardEvent, i: number): void {
  if (e.key === 'Delete' || e.key === 'Backspace') {
    e.preventDefault()
    void remove(i)
  }
}

defineExpose({ commit })
</script>

<template>
  <div ref="root" class="token-field" :data-full="full || undefined">
    <div class="token-field-control">
      <input
        :id="id"
        ref="input"
        v-model="text"
        class="input"
        type="text"
        :name="name"
        role="combobox"
        aria-autocomplete="list"
        :aria-expanded="shown"
        :aria-controls="listId"
        :aria-activedescendant="shown && active >= 0 ? optionId(active) : undefined"
        :aria-describedby="describedby"
        :aria-invalid="invalid"
        autocomplete="off"
        autocapitalize="none"
        spellcheck="false"
        enterkeyhint="enter"
        :data-testid="testid"
        :data-count="modelValue.length"
        @input="onInput"
        @keydown="onKey"
        @blur="onBlur"
      />
      <ul v-show="shown" :id="listId" ref="list" class="token-field-list" role="listbox" :aria-label="t('tokenField.suggestions')" :data-testid="`${testid}-list`">
        <li
          v-for="(s, i) in shown ? matches : []"
          :id="optionId(i)"
          :key="s"
          class="token-field-option"
          role="option"
          :aria-selected="i === active"
          :data-active="i === active"
          :data-testid="`${testid}-option`"
          :data-value="s"
          @pointerdown.prevent
          @pointerenter="active = i"
          @click="take(i)"
        >
          {{ s }}
        </li>
      </ul>
    </div>
    <p v-if="full" :id="fullId" class="field-note" :data-testid="`${testid}-full`">{{ t('tokenField.full', { max }) }}</p>
    <ul v-if="modelValue.length" ref="items" class="tag-list token-field-items" :aria-label="label" :data-testid="`${testid}-items`">
      <li v-for="(v, i) in modelValue" :key="v" class="tag token" :data-invalid="broken(v) || undefined" :data-testid="`${testid}-item`" :data-value="v">
        <Icon v-if="broken(v)" name="alert" class="token-mark" />
        <span class="token-text">{{ v }}<span v-if="broken(v)" class="visually-hidden">{{ ' ' }}{{ t('tokenField.broken') }}</span></span>
        <button
          type="button"
          class="token-remove"
          data-token-remove
          :tabindex="i === 0 ? 0 : -1"
          :aria-label="t('tokenField.remove', { value: v })"
          :title="t('tokenField.remove', { value: v })"
          :data-testid="`${testid}-remove`"
          @click="remove(i)"
          @keydown="onItemKey($event, i)"
        >
          <Icon name="x" />
        </button>
      </li>
    </ul>
    <p class="visually-hidden" role="status">{{ said }}</p>
  </div>
</template>
