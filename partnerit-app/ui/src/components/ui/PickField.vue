<script setup lang="ts">
// A field that chooses one of many: an input that shows what is chosen and, while something is typed in it, searches the
// list under it (job-an8e; a login of a large organisation sees hundreds of subscriptions). It stands where a drop-down
// list stands while the choices are few. Generic: the caller gives the choices in named groups and the words to search.
//
// The ARIA combobox pattern with a listbox (aria-activedescendant), as in TokenField.vue, and the list stands in the flow
// for the same reason as there. The keyboard:
//   typing      searches: every word typed must be in the choice's words; the first match is marked
//   Up, Down    open the list, and move in it (Page Up and Page Down by ten)
//   Enter       takes the marked one, or opens the list. It never submits the form: a key held since the dialog opened, or
//               pressed once too often, must not act on a choice nobody looked at
//   Escape      closes the list and brings back what was chosen; the dialog stays. The next one is the dialog's
// What is typed and not taken is not a choice, and not the old choice either: it stays in the field and `pending` is true,
// so the form can ask for a choice instead of acting on the one before. That holds while the keyboard is in the field also for
// a text that reads like the choice's name, because others may have the same name; left like that, it is the choice.
//
// Two thousand choices: only the first part of the list is drawn, and more of it as it is scrolled or walked through. The
// screen reader hears each choice's place among all of them (aria-setsize, aria-posinset).
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import Icon from './Icon.vue'

export interface PickItem {
  value: string
  text: string
  /** A second line that tells it from others of the same name: an id, an address. */
  detail?: string | null
  /** A state worth knowing before it is taken. */
  mark?: string | null
  /** What is searched besides the text and the detail. */
  search?: string
}
export interface PickGroup {
  key: string
  label: string
  items: PickItem[]
}

const props = defineProps<{ id: string; modelValue: string; groups: PickGroup[]; label: string; describedby?: string; invalid?: boolean; name?: string; autofocus?: boolean; /** Of the input; the parts have `-list`, `-option`, `-count`. */ testid: string }>()
const emit = defineEmits<{ 'update:modelValue': [value: string]; 'update:pending': [pending: boolean] }>()
const { t } = useI18n()

/** Choices drawn at first, and how many more each time the end of what is drawn comes near. */
const PART = 100

const input = ref<HTMLInputElement | null>(null)
const list = ref<HTMLElement | null>(null)
const open = ref(false)
/** The marked choice, by its value: its place changes when the list is read again. Null when none is marked. */
const markedValue = ref<string | null>(null)
const drawn = ref(PART)
/** Something is typed and not taken, also when it reads like the name of what is chosen. */
const typed = ref(false)
/** What the open list is searched for; empty for the whole list. */
const query = ref('')

const all = computed(() => props.groups.flatMap((g) => g.items.map((item) => ({ item, group: g.key, hay: `${item.text} ${item.detail ?? ''} ${item.search ?? ''}`.toLowerCase() }))))
const chosen = computed(() => all.value.find((x) => x.item.value === props.modelValue)?.item)
const text = ref(chosen.value?.text ?? '')
const matches = computed(() => {
  const words = query.value.toLowerCase().split(/\s+/).filter(Boolean)
  return words.length ? all.value.filter((x) => words.every((w) => x.hay.includes(w))) : all.value
})
const active = computed(() => (markedValue.value === null ? -1 : matches.value.findIndex((x) => x.item.value === markedValue.value)))
const totals = computed(() => {
  const n: Record<string, number> = {}
  for (const x of matches.value) n[x.group] = (n[x.group] ?? 0) + 1
  return n
})
/** What is drawn, in its groups; `at` is the place among all matches. */
const parts = computed(() => {
  const of = new Map<string, { item: PickItem; at: number }[]>()
  if (open.value)
    for (const [at, x] of matches.value.slice(0, drawn.value).entries()) {
      const items = of.get(x.group)
      if (items) items.push({ item: x.item, at })
      else of.set(x.group, [{ item: x.item, at }])
    }
  return props.groups.filter((g) => of.has(g.key)).map((g) => ({ key: g.key, label: g.label, items: of.get(g.key)! }))
})
const said = computed(() => {
  if (!open.value) return ''
  if (!matches.value.length) return t('pickField.none', { text: text.value.trim() })
  return query.value ? t('pickField.count', { n: matches.value.length, total: all.value.length }) : t('pickField.all', { total: all.value.length })
})
const shown = computed(() => open.value && matches.value.length > 0)

const listId = `${props.id}-list`
const optionId = (i: number) => `${props.id}-option-${i}`

// At once: a submit that the same click starts reads it (`settle`).
watch(typed, (now) => emit('update:pending', now), { flush: 'sync' })
// The caller's list was read again, or another choice was made from outside.
watch(chosen, (now) => {
  if (!typed.value) text.value = now?.text ?? ''
})

async function mark(i: number): Promise<void> {
  markedValue.value = matches.value[i]?.item.value ?? null
  if (i >= drawn.value - 1) drawn.value = i + PART
  await nextTick()
  if (i >= 0) document.getElementById(optionId(i))?.scrollIntoView({ block: 'nearest' })
}
/** Marks what is chosen, else the first match. */
const markFirst = () => mark(query.value ? 0 : Math.max(0, matches.value.findIndex((x) => x.item.value === props.modelValue)))

// The list was read again while it is open: the mark stays on its choice. A marked choice that left the list leaves none
// marked, so the Enter that was meant for it takes nothing. The list follows the mark only when the mark was in sight.
watch(matches, () => {
  if (!open.value || markedValue.value === null) return
  if (active.value < 0) return void (markedValue.value = null)
  const l = list.value?.getBoundingClientRect()
  const row = list.value?.querySelector('[data-active=true]')?.getBoundingClientRect()
  if (l && row && row.bottom > l.top && row.top < l.bottom) void mark(active.value)
  else if (active.value >= drawn.value) drawn.value = active.value + PART
})

async function show(): Promise<void> {
  if (open.value) return
  query.value = typed.value ? text.value.trim() : ''
  open.value = true
  drawn.value = PART
  await nextTick()
  // The whole list first, then the marked one in it: in a small window the list may start under the dialog's edge.
  list.value?.scrollIntoView({ block: 'nearest' })
  await markFirst()
}
function shut(): void {
  open.value = false
  markedValue.value = null
}
/** What was chosen is in the field again. */
function restore(): void {
  typed.value = false
  text.value = chosen.value?.text ?? ''
  shut()
}

function onInput(): void {
  typed.value = true
  query.value = text.value.trim()
  drawn.value = PART
  if (!open.value) void show()
  else {
    if (list.value) list.value.scrollTop = 0
    void markFirst()
  }
}

async function take(item: PickItem): Promise<void> {
  typed.value = false
  text.value = item.text
  shut()
  if (item.value !== props.modelValue) emit('update:modelValue', item.value)
  await nextTick()
  // The next letter starts a new search.
  input.value?.select()
}

function onKey(e: KeyboardEvent): void {
  if (e.isComposing) return
  const step = { ArrowDown: 1, ArrowUp: -1, PageDown: 10, PageUp: -10 }[e.key]
  if (step) {
    e.preventDefault()
    const n = matches.value.length
    if (!open.value) void show()
    else if (n && active.value < 0) void mark(step < 0 ? n - 1 : 0)
    else if (n) void mark(Math.abs(step) === 1 ? (active.value + step + n) % n : Math.min(n - 1, Math.max(0, active.value + step)))
  } else if (e.key === 'Enter') {
    e.preventDefault()
    if (!open.value) void show()
    else if (active.value >= 0) void take(matches.value[active.value].item)
  } else if (e.key === 'Escape' && (open.value || typed.value)) {
    // A prevented keydown makes no close request, so the dialog around the field stays.
    e.preventDefault()
    e.stopPropagation()
    restore()
    // The next letter starts a new search.
    void nextTick(() => input.value?.select())
  }
}

function onClick(): void {
  if (open.value) return
  if (!typed.value) input.value?.select()
  void show()
}

// Closing the list moves everything under it. When a press outside takes the keyboard away, the list closes after that
// press has done its click; otherwise the button would leave from under the pointer between the press and the release.
let pressed = false
const onPress = () => (pressed = true)
const onRelease = () => {
  if (!pressed) return
  pressed = false
  setTimeout(() => {
    if (document.activeElement === input.value) return
    settle()
    shut()
  })
}
/** An emptied field, and one that reads as what is chosen, are not a search once the keyboard has left: the choice stands. */
function settle(): void {
  if (document.activeElement === input.value || (text.value.trim() && text.value !== chosen.value?.text)) return
  typed.value = false
  text.value = chosen.value?.text ?? ''
}
onMounted(() => {
  window.addEventListener('pointerdown', onPress, true)
  window.addEventListener('pointerup', onRelease, true)
  window.addEventListener('pointercancel', onRelease, true)
  // Before the pressed button acts on it, and not before the press has met the button: the form changes with it.
  window.addEventListener('click', settle, true)
})
onBeforeUnmount(() => {
  window.removeEventListener('pointerdown', onPress, true)
  window.removeEventListener('pointerup', onRelease, true)
  window.removeEventListener('pointercancel', onRelease, true)
  window.removeEventListener('click', settle, true)
})
function onBlur(): void {
  if (pressed) return
  settle()
  shut()
}

function onScroll(): void {
  const l = list.value
  if (l && drawn.value < matches.value.length && l.scrollTop + 2 * l.clientHeight > l.scrollHeight) drawn.value += PART
}
</script>

<template>
  <div class="pick-field">
    <span class="select-wrap">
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
        :autofocus="autofocus"
        autocomplete="off"
        autocapitalize="none"
        spellcheck="false"
        enterkeyhint="done"
        :data-testid="testid"
        :data-value="modelValue"
        @focus="typed || input?.select()"
        @input="onInput"
        @keydown="onKey"
        @click="onClick"
        @blur="onBlur"
      />
      <Icon name="chevronDown" />
    </span>
    <p class="muted pick-field-count" :class="{ 'visually-hidden': !open }" role="status" :data-testid="`${testid}-count`">{{ said }}</p>
    <!-- tabindex -1: a part that scrolls would otherwise be a tab stop of its own. -->
    <div v-show="shown" :id="listId" ref="list" class="pick-field-list" role="listbox" tabindex="-1" :aria-label="label" :data-testid="`${testid}-list`" @mousedown.prevent @scroll.passive="onScroll">
      <ul v-for="g in parts" :key="g.key" role="group" :aria-labelledby="`${listId}-${g.key}`">
        <li :id="`${listId}-${g.key}`" class="pick-field-group" role="presentation">{{ g.label }} <span class="muted">{{ totals[g.key] }}</span></li>
        <li
          v-for="{ item, at } in g.items"
          :id="optionId(at)"
          :key="item.value"
          class="pick-field-option"
          role="option"
          :aria-selected="at === active"
          :aria-setsize="matches.length"
          :aria-posinset="at + 1"
          :data-active="at === active"
          :data-testid="`${testid}-option`"
          :data-value="item.value"
          @pointermove="markedValue = item.value"
          @click="take(item)"
        >
          <span class="pick-field-text">{{ item.text }}</span>
          <span v-if="item.mark" class="badge" data-tone="neutral" :data-testid="`${testid}-mark`">{{ item.mark }}</span>
          <span v-if="item.detail" class="pick-field-detail">{{ item.detail }}</span>
        </li>
      </ul>
    </div>
  </div>
</template>
