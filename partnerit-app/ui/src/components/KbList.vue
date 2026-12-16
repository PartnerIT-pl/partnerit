<script setup lang="ts">
// The list of the Systems view (KbView.vue): the systems with their hosts, clusters and cloud accounts, then those without
// a system, then one line for the contexts of kubectl and the profiles of AWS this core has and nobody linked yet (it opens
// TargetLink.vue; linking from here is also in a system's page).
//
// At its top a field finds an item (forms/forms: a `<search>` with a visible label): it has the keyboard when the view
// opens, so a known host is the shortcut, a few letters and Enter. Every word typed has to occur in the name, the
// address, the short identifier, or the name or prefix of the system; Enter shows the first item that matches by
// itself, Arrow Down goes into the list, Escape empties the field first and closes the view after that. How many items
// are left is said politely.
// The list is one tab stop (roving tabindex: the arrow keys, Home and End move; Enter or a click shows the item). A host
// in several systems stands under each of them; only the row it was chosen in is marked.
import { computed, nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { HostRow, SystemRow, Target } from '../kb-api'
import { hostRow, kb, sameTarget } from '../kb'
import { hostName } from '../registry'
import { openKbDialog } from '../kb-dialogs'
import { freeCount, targetRow, targets } from '../targets'
import { useRoving } from '../roving'
import Icon from './ui/Icon.vue'
import KbListItem from './KbListItem.vue'

const emit = defineEmits<{ /** `found`: chosen with Enter in the field, so the keyboard goes on to the item's page. */ show: [target: Target, via: string | null, found: boolean] }>()
const { t } = useI18n()
const list = ref<HTMLElement | null>(null)
const field = ref<HTMLInputElement | null>(null)

// ---- what is listed

const words = computed(() => kb.filter.trim().toLowerCase().split(/\s+/).filter(Boolean))
const systemText = (s: SystemRow) => `${s.name} ${s.prefix} ${s.area ?? ''}`
const hostText = (h: HostRow) => [hostName(h), targetRow(h.host_id)?.label ?? '', h.machine_name ?? '', h.address ?? '', ...h.addresses, h.short_id].join(' ')
const has = (text: string) => words.value.every((w) => text.toLowerCase().includes(w))

/** The systems that match, or that have a host that does; a system that matches keeps all its hosts. */
const systems = computed(() =>
  words.value.length
    ? kb.systems.flatMap((s) => {
        const hosts = has(systemText(s)) ? s.hosts : s.hosts.filter((h) => has(`${hostText(h)} ${systemText(s)}`))
        return hosts.length || has(systemText(s)) ? [{ ...s, hosts }] : []
      })
    : kb.systems,
)
const unassigned = computed(() => (words.value.length ? kb.unassigned.filter((h) => has(hostText(h))) : kb.unassigned))
const found = computed(() => new Set([...systems.value.flatMap((s) => s.hosts), ...unassigned.value].map((h) => h.host_id)).size)
/** How many contexts and profiles are not linked; while something is searched for, how many of them match. */
const free = computed(() =>
  words.value.length ? [...(targets.view?.contexts_free.map((c) => `${c.context} ${c.server ?? ''}`) ?? []), ...(targets.view?.profiles_free.map((p) => `${p.profile} ${p.account ?? ''}`) ?? [])].filter(has).length : freeCount(),
)
const unread = computed(() => (words.value.length ? 0 : (targets.view?.problems.length ?? 0)))
const nothing = computed(() => words.value.length > 0 && !systems.value.length && !unassigned.value.length && !free.value)

/** What Enter in the field shows: the first item that matches by itself, else the first that is listed. */
const first = computed<{ target: Target; via: string | null } | null>(() => {
  const rows = [
    ...systems.value.flatMap((s) => [
      { target: { kind: 'system' as const, id: s.id }, via: null, own: has(systemText(s)) },
      ...s.hosts.map((h) => ({ target: { kind: 'host' as const, id: h.host_id }, via: s.id, own: has(hostText(h)) })),
    ]),
    ...unassigned.value.map((h) => ({ target: { kind: 'host' as const, id: h.host_id }, via: null, own: true })),
  ]
  return rows.find((r) => r.own) ?? rows[0] ?? null
})

function onFieldKey(e: KeyboardEvent): void {
  if (e.isComposing || e.ctrlKey || e.altKey || e.metaKey) return
  if (e.key === 'ArrowDown') {
    e.preventDefault()
    items()[0]?.focus()
  } else if (e.key === 'Enter') {
    e.preventDefault()
    if (words.value.length && first.value) emit('show', first.value.target, first.value.via, true)
  } else if (e.key === 'Escape' && kb.filter) {
    e.preventDefault()
    kb.filter = ''
  }
}

function onListKey(e: KeyboardEvent): void {
  if (e.key !== 'ArrowUp' || document.activeElement !== items()[0]) return
  e.preventDefault()
  e.stopPropagation()
  field.value?.focus()
}

// ---- the keyboard

const { items } = useRoving(list, {
  items: '[data-kb-item]',
  orientation: 'vertical',
  current: () => list.value?.querySelector<HTMLElement>('[aria-current=true]') ?? null,
})

/** The row of the shown host that is marked: the one it was chosen in, else its first system's (null: no system). */
const markedVia = computed(() => {
  const ids = kb.selected?.kind === 'host' ? (hostRow(kb.selected.id)?.system_ids ?? []) : []
  return kb.via && ids.includes(kb.via) ? kb.via : (ids[0] ?? null)
})
const current = (target: Target, via: string | null = null) => sameTarget(kb.selected, target) && (target.kind === 'system' || markedVia.value === via)

function clear(): void {
  kb.filter = ''
  void nextTick(() => field.value?.focus())
}

defineExpose({
  /** The field, when it can take the keyboard (a compact window hides the list while it shows an item). */
  focusFilter: () => {
    if (!field.value?.getClientRects().length) return false
    field.value.focus()
    return true
  },
  /** The item that is shown, else the first one. False when the list is not in view or empty. */
  focusList: () => {
    const el = list.value?.querySelector<HTMLElement>('[aria-current=true]') ?? items()[0]
    el?.focus()
    return Boolean(el && document.activeElement === el)
  },
})
</script>

<template>
  <div class="kb-pane">
    <search class="kb-find">
      <label for="kb-filter">{{ t('kb.find.label') }}</label>
      <input
        id="kb-filter"
        ref="field"
        v-model="kb.filter"
        class="input"
        type="search"
        name="kb-filter"
        autocomplete="off"
        autocapitalize="none"
        spellcheck="false"
        enterkeyhint="go"
        aria-describedby="kb-filter-count"
        :placeholder="t('kb.find.example')"
        data-testid="kb-filter"
        @keydown="onFieldKey"
      />
    </search>
    <p id="kb-filter-count" class="visually-hidden" role="status" data-testid="kb-filter-count">{{ words.length ? t('kb.find.count', { systems: systems.length, hosts: found }) : '' }}</p>
    <nav ref="list" class="kb-list" :aria-label="t('kb.list.label')" data-testid="kb-list" @keydown="onListKey">
      <div v-if="nothing" class="kb-list-none" data-testid="kb-filter-none">
        <p>{{ t('kb.find.none', { text: kb.filter.trim() }) }}</p>
        <button type="button" class="btn btn-sm" data-testid="kb-filter-clear" @click="clear()">{{ t('kb.find.clear') }}</button>
      </div>
      <section v-if="!words.length || systems.length" class="kb-group" aria-labelledby="kb-systems-title">
        <h3 id="kb-systems-title" class="kb-group-title">{{ t('kb.list.systems') }} <span class="muted">{{ systems.length }}</span></h3>
        <p v-if="!systems.length" class="field-hint kb-group-empty" data-testid="kb-systems-none">{{ t('kb.list.noSystems') }}</p>
        <ul v-else class="kb-items">
          <li v-for="s in systems" :key="s.id">
            <button type="button" class="kb-item" data-kb-item data-testid="kb-system" :data-id="s.id" :aria-current="current({ kind: 'system', id: s.id }) ? 'true' : undefined" @click="emit('show', { kind: 'system', id: s.id }, null, false)">
              <Icon name="layers" />
              <span class="kb-item-text"><span class="kb-item-name" data-testid="kb-system-name">{{ s.name }}</span></span>
              <code class="kb-item-tag">{{ s.prefix }}</code>
            </button>
            <ul v-if="s.hosts.length" class="kb-items kb-subitems">
              <li v-for="h in s.hosts" :key="h.host_id">
                <KbListItem :host="h" :system-id="s.id" :current="current({ kind: 'host', id: h.host_id }, s.id)" @show="emit('show', { kind: 'host', id: h.host_id }, s.id, false)" />
              </li>
            </ul>
          </li>
        </ul>
      </section>
      <section v-if="!words.length || unassigned.length" class="kb-group" aria-labelledby="kb-unassigned-title" data-testid="kb-unassigned">
        <h3 id="kb-unassigned-title" class="kb-group-title">{{ t('kb.list.unassigned') }} <span class="muted">{{ unassigned.length }}</span></h3>
        <p v-if="!unassigned.length" class="field-hint kb-group-empty" data-testid="kb-unassigned-none">{{ t('kb.list.noUnassigned') }}</p>
        <ul v-else class="kb-items">
          <li v-for="h in unassigned" :key="h.host_id">
            <KbListItem :host="h" :system-id="null" :current="current({ kind: 'host', id: h.host_id })" @show="emit('show', { kind: 'host', id: h.host_id }, null, false)" />
          </li>
        </ul>
      </section>
      <section v-if="free || unread" class="kb-group" aria-labelledby="kb-free-title" data-testid="kb-free" :data-count="free">
        <h3 id="kb-free-title" class="kb-group-title">{{ t('targets.free.title') }} <span class="muted">{{ free }}</span></h3>
        <button type="button" class="kb-item" data-kb-item aria-haspopup="dialog" data-testid="kb-free-link" @click="openKbDialog({ kind: 'target-link', system: null, context: null })">
          <Icon name="cluster" />
          <span class="kb-item-text">
            <span class="kb-item-name">{{ t('targets.link.open') }}</span>
            <span v-if="unread" class="kb-item-line"><span class="kb-item-trouble" data-testid="kb-free-unread"><Icon name="alert" />{{ t('targets.free.unread', { n: unread }) }}</span></span>
          </span>
        </button>
      </section>
    </nav>
  </div>
</template>
