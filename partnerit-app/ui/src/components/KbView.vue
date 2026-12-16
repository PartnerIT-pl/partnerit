<script setup lang="ts">
// The "Systems" view: the registry of this workstation (systems with their hosts, and the hosts without a system) and
// what the knowledge base holds about each (src-tauri/src/registry.rs, src-tauri/src/kb_view.rs). Like the audit and
// incidents views it covers the terminals; Escape or Close goes back.
//
// Two panes, master and detail (there is no guide for the pattern; it is a list of buttons and a region):
//   - the list: one tab stop (roving tabindex, the arrow keys, Home and End move; Enter or a click shows the item); the
//     shown item is marked with aria-current. A host in several systems is listed under each of them, with the others
//     named in its line ("also in"); only the row it was chosen in is marked. Hosts without a system have their own
//     group: it is where a host waits when its question was put off ("decide later");
//     A host that is a clone (it shares an SSH host key or an RDP certificate with a host of another name, job-7t6) has
//     a warning-coloured mark after its name; its row's hint (v-tip: the title, or a hint popover shown on hover and
//     on keyboard focus where the platform has interest invokers) names the hosts and the shared keys;
//   - the detail: the name with what identifies it and the PartnerIT cores it is reached from (registry `reachable_from`,
//     newest connection first: a core on this window's list by its name there, the core in use marked, any other by
//     the account and computer it runs under; for a clone also the duplicate keys, in words, each other host a
//     way to it: ui-components/tooltip keeps what a person needs in order to act out of a hint), the actions of the
//     registry (choose a system, add to one more, and per system "take out of"; the hint says the notes there are kept, hidden while the host is out), and four
//     tabs (ui-components/tabs: selection follows focus) for the generated document, the facts as data (KbFacts.vue:
//     the agents' facts beside the collected ones, conflicts marked), the notes and the settings of the collection.
// A system's detail has one quiet, small action, "Delete system…" (job-8nok): the question that confirms it by the typed
// name is SystemDeleteConfirm.vue; afterwards a notification says what was removed and the keyboard goes to the list.
// A compact window shows one pane at a time, with a way back to the list.
//
// A host's detail also has Connect (design direct-connect.md 15: the connection dialog, ConnectDialog.vue; Ctrl+Shift+O on
// a host's row or with a host shown goes straight there) and the host's ways in (AccessList.vue), between its systems
// and the tabs.
//
// This component also hosts what the registry asks of the user, because it lives as long as the workspace: the
// notification of a new host (it never opens the question by itself: an agent is connecting at that moment) and the
// question itself, HostSystemDialog.vue, opened from the notification or from here.
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { AddedByAgent, HostRow, ReachRow, SystemRow, Target } from '../kb-api'
import { cores, coreLabel, coreTag } from '../cores'
import { app } from '../state'
import { closeKb, hostEntry, hostEntryIn, hostRow, kb, KB_TABS, reloadKb, sameTarget, selectTarget, systemEntry, systemRow, type KbTab } from '../kb'
import { cloneGroups, listNames, listParts } from '../clones'
import { kbErrorText, shortId, when } from '../kb-text'
import { withKeys } from '../keyboard'
import { notify, withdraw } from '../notify'
import { showView } from '../panels'
import { hostName, openHostDialog, pruneWaiting, registry, seenAdded, showInKb, unassignHost } from '../registry'
import type { SystemDeleted } from '../kb-api'
import { useRoving } from '../roving'
import { formatSize } from '../text'
import { focusActiveTerminal } from '../workspace'
import { openConnect } from '../access'
import AccessList from './AccessList.vue'
import HostSystemDialog from './HostSystemDialog.vue'
import KbCollection from './KbCollection.vue'
import KbFacts from './KbFacts.vue'
import KbMarkdown from './KbMarkdown'
import KbNotes from './KbNotes.vue'
import SystemDeleteConfirm from './SystemDeleteConfirm.vue'
import EmptyState from './ui/EmptyState.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import StatusBadge from './ui/StatusBadge.vue'

const { t, te, locale } = useI18n()
const heading = ref<HTMLElement | null>(null)
const detailHeading = ref<HTMLElement | null>(null)
const list = ref<HTMLElement | null>(null)
const tablist = ref<HTMLElement | null>(null)
const detailActions = ref<HTMLElement | null>(null)
let opener: HTMLElement | null = null

/** What the last action of the registry here did or why it failed (under the detail's heading). */
const status = ref<{ tone: 'info' | 'danger'; text: string } | null>(null)
const busy = ref(false)
/** The document as Markdown formatted for reading, or the file's text as it is. */
const plain = ref(false)

const nothing = computed(() => kb.loaded && !kb.problem && !kb.systems.length && !kb.unassigned.length)
const isNew = (id: string) => registry.waiting.some((w) => w.host_id === id)
const hostLabel = (h: HostRow) => hostName(h)
const sel = computed(() => kb.selected)
const selSystem = computed<SystemRow | undefined>(() => (sel.value?.kind === 'system' ? systemRow(sel.value.id) : undefined))
const selHost = computed<HostRow | undefined>(() => (sel.value?.kind === 'host' ? hostRow(sel.value.id) : undefined))
/** Which agent added a record, when and why (the agent's own words, quoted). */
const addedText = (a: AddedByAgent) => t('registry.added.by', { agent: a.agent, time: when(a.at), why: a.why })
/** The systems of the shown host, in placement order; one the registry no longer names shows its identifier. */
const hostSystems = computed(() => (selHost.value?.system_ids ?? []).map((id) => systemRow(id) ?? { id, name: shortId(id), prefix: '' }))
const selName = computed(() => (selSystem.value ? selSystem.value.name : selHost.value ? hostLabel(selHost.value) : ''))
const current = (target: Target) => sameTarget(kb.selected, target)
/** The hosts that share a key with the shown host, by the keys they share. */
const selClones = computed(() => cloneGroups(selHost.value?.duplicate_of))
/** The hint of a host's row: the duplicate keys and the hosts that have them too; '' for a host that is no clone. */
function cloneTip(h: HostRow): string {
  const groups = cloneGroups(h.duplicate_of)
  if (!groups.length) return ''
  const details = groups.map((g) => t(`kb.clones.${g.clause}`, { hosts: listNames(locale.value, g.hosts.map((x) => x.name)) }))
  return t('kb.clones.tip', { details: details.join(' ') })
}
/**
 * The cores the shown host is reached from, as the person knows them: by the name on this window's list when the core
 * is on it (`here`: the core this window uses now), else only by the account and computer it runs under.
 */
const selReach = computed(() =>
  (selHost.value?.reachable_from ?? []).map((r: ReachRow) => {
    const linked = app.state?.core?.state === 'linked' ? app.state.core.instance : null
    const row = cores.view?.cores.find((c) => (c.active && linked === r.instance) || c.core?.instance === r.instance)
    return { ...r, where: `${r.account}@${r.host}`, name: row ? coreLabel(t, row) : null, here: linked === r.instance }
  }),
)
const cloneNames = (g: { hosts: { name: string }[] }) => listParts(locale.value, g.hosts.map((x) => x.name))
/** The row of the shown host that is marked: the one it was chosen in, else its first system's (null: no system). */
const markedVia = computed(() => {
  const ids = selHost.value?.system_ids ?? []
  return kb.via && ids.includes(kb.via) ? kb.via : (ids[0] ?? null)
})
const currentHost = (id: string, systemId: string | null) => current({ kind: 'host', id }) && markedVia.value === systemId
const systemNames = (ids: string[]) => ids.map((id) => systemRow(id)?.name ?? shortId(id)).join(', ')

/** What the knowledge base holds about an item, in a few words. */
function systemLine(s: SystemRow): string {
  const hosts = t('kb.list.hosts', { n: s.hosts.length })
  const e = systemEntry(s.id)
  return e ? hosts : `${hosts} · ${t('kb.list.notDescribed')}`
}
/** A host's line under one system (or among the hosts without one): its facts, its notes there, its other systems. */
function hostLine(h: HostRow, systemId: string | null): string {
  const e = hostEntryIn(h.host_id, systemId) ?? hostEntry(h.host_id)
  const parts = [e ? t('kb.list.facts', { n: e.facts }) : t('kb.list.notDescribed')]
  if (h.connected === false) parts.unshift(t('kb.list.notConnected'))
  const notes = hostEntryIn(h.host_id, systemId)?.notes ?? 0
  if (notes) parts.push(t('kb.list.notes', { n: notes }))
  const others = h.system_ids.filter((id) => id !== systemId)
  if (systemId && others.length) parts.push(t('kb.list.alsoIn', { systems: systemNames(others) }))
  return parts.join(' · ')
}

// ---- opening, closing, the keyboard

function close(): void {
  const back = opener
  showView(null)
  requestAnimationFrame(() => {
    if (back?.isConnected && back.offsetParent !== null) back.focus()
    else focusActiveTerminal()
  })
}

function onKey(e: KeyboardEvent): void {
  if (e.key !== 'Escape' || e.defaultPrevented) return
  if ((e.target as HTMLElement).closest('dialog, [popover]')) return
  e.preventDefault()
  close()
}

watch(
  () => kb.open,
  (open) => {
    if (!open) return
    opener = document.activeElement instanceof HTMLElement && document.activeElement !== document.body ? document.activeElement : null
    seenAdded()
    void reloadKb().then(pruneWaiting)
    void nextTick(() => requestAnimationFrame(() => heading.value?.focus()))
  },
  { immediate: true },
)
onBeforeUnmount(() => closeKb())

useRoving(list, {
  items: '[data-kb-item]',
  orientation: 'vertical',
  current: () => list.value?.querySelector<HTMLElement>('[aria-current=true]') ?? null,
})
useRoving(tablist, {
  items: '[role=tab]',
  focusgroup: 'tablist',
  current: () => tablist.value?.querySelector<HTMLElement>('[aria-selected=true]') ?? null,
  onMove: (el) => {
    kb.tab = el.dataset.tab as KbTab
  },
})

/** Shows an item (a host as listed under `via`). In a compact window the detail replaces the list, so the keyboard
 *  goes to its heading. */
function show(target: Target, via: string | null = null): void {
  if (!sameTarget(kb.selected, target)) status.value = null
  selectTarget(target, undefined, via)
  void nextTick(() => {
    if (getComputedStyle(list.value ?? document.body).display === 'none') detailHeading.value?.focus()
  })
}

/** Shows another host of a clone from the detail; the keyboard goes to its heading, since the link is replaced. */
function showClone(id: string): void {
  show({ kind: 'host', id })
  void nextTick(() => detailHeading.value?.focus())
}

function backToList(): void {
  kb.pane = 'list'
  void nextTick(() => list.value?.querySelector<HTMLElement>('[aria-current=true]')?.focus())
}

// ---- the registry's actions

function chooseSystem(h: HostRow): void {
  openHostDialog({ host_id: h.host_id, machine_name: h.machine_name, address: h.address })
}

/** Takes the host out of one system. Its button goes with the placement, so the keyboard moves to the actions. */
async function unassign(h: HostRow, system: { id: string; name: string }): Promise<void> {
  if (busy.value) return
  busy.value = true
  const { placement, problem } = await unassignHost(h.host_id, system.id)
  busy.value = false
  if (problem) status.value = { tone: 'danger', text: kbErrorText(t, te, problem) }
  else {
    const left = placement?.host.system_ids.length ?? hostRow(h.host_id)?.system_ids.length ?? 0
    const doc = placement?.documents.error ? ` ${t('kb.detail.documentsLater')}` : ''
    status.value = { tone: 'info', text: t(left ? 'kb.detail.unassigned' : 'kb.detail.unassignedLast', { host: hostLabel(h), system: system.name }) + doc }
  }
  await nextTick()
  detailActions.value?.querySelector<HTMLElement>('[data-testid="kb-choose-system"],[data-testid="kb-add-system"]')?.focus()
}

// ---- deleting a system (job-8nok): asked in SystemDeleteConfirm.vue; afterwards a notification says what happened and
// the keyboard goes to the list, since the system's detail is gone.

/** The system whose deletion is being asked, while the question is open. */
const deleting = ref<SystemRow | null>(null)

function askDelete(s: SystemRow): void {
  deleting.value = s
}

async function deleted(r: SystemDeleted): Promise<void> {
  const name = deleting.value?.name ?? shortId(r.system)
  deleting.value = null
  status.value = null
  const parts: string[] = []
  if (r.unassignedHosts.length) parts.push(t('kb.delete.doneHosts', { n: r.unassignedHosts.length }))
  const what = r.removed.knowledge && r.removed.issues ? 'doneBoth' : r.removed.knowledge ? 'doneKnowledge' : r.removed.issues ? 'doneIssues' : null
  if (what) parts.push(t(`kb.delete.${what}`))
  notify({ key: `system-deleted-${r.system}`, tone: 'info', icon: 'check', title: t('kb.delete.done', { name }), text: parts.join(' ') || undefined, timeout: 12000, testid: 'toast-system-deleted' })
  await nextTick()
  requestAnimationFrame(() => (list.value?.querySelector<HTMLElement>('[aria-current=true]') ?? list.value?.querySelector<HTMLElement>('[data-kb-item]') ?? heading.value)?.focus())
}

// ---- tabs

function selectTab(tab: KbTab): void {
  kb.tab = tab
}

const notesCount = computed(() => kb.notes?.notes.length ?? 0)
/** Agents' facts that disagree with a collected value: counted on the tab, so a conflict is found without opening it. */
const conflictCount = computed(() => (kb.facts?.hosts ?? []).reduce((n, h) => n + h.agent.filter((f) => f.conflict).length, 0))

// ---- notifications of the registry (they wait in the bar's count; a notification that goes loses nothing)

watch(
  () => registry.waiting.map((w) => w.host_id),
  (ids, before) => {
    const old = new Set(before ?? [])
    for (const id of before ?? []) if (!ids.includes(id)) withdraw(`host-${id}`)
    for (const w of registry.waiting) {
      // A host an agent added is told of below.
      if (old.has(w.host_id) || w.connected === false) continue
      const host = hostName(w)
      notify({
        key: `host-${w.host_id}`,
        tone: 'info',
        icon: 'server',
        title: t('registry.toast.title', { host }),
        text: t('registry.toast.text'),
        timeout: 15000,
        testid: 'toast-host',
        action: { label: t('registry.toast.choose'), run: () => openHostDialog(w, w.lookup), testid: 'toast-host-choose' },
      })
    }
  },
  { immediate: true },
)

/** One notification for all an agent added since the user last looked: an inventory can be dozens of hosts. */
watch(
  () => registry.added.length,
  (n, before) => {
    if (!n) return withdraw('agent-added')
    if (n <= (before ?? 0)) return
    const last = registry.added[n - 1]!
    notify({
      key: 'agent-added',
      tone: 'info',
      icon: last.target.kind === 'system' ? 'layers' : 'server',
      title: n === 1 ? t('registry.added.toastOne', { name: last.name }) : t('registry.added.toastMany', { n, name: last.name }),
      text: t('registry.added.toastText', { agent: last.agent }),
      timeout: 15000,
      testid: 'toast-agent-added',
      action: { label: t('registry.placed.show'), run: () => showInKb(last.target), testid: 'toast-agent-added-show' },
    })
  },
  { immediate: true },
)

watch(
  () => registry.placed?.key,
  () => {
    const p = registry.placed
    if (!p) return
    const system = p.placement.system
    if (!system) return
    notify({
      key: 'host-placed',
      tone: 'info',
      icon: 'check',
      title: t('registry.placed.title', { host: hostName(p.host), system: system.name }),
      text: p.placement.documents.error ? t('kb.detail.documentsLater') : undefined,
      timeout: 10000,
      testid: 'toast-host-placed',
      action: { label: t('registry.placed.show'), run: () => showInKb({ kind: 'system', id: system.id }), testid: 'toast-host-placed-show' },
    })
  },
)

// A host that got its system elsewhere (an agent, the dialog) no longer waits.
watch(() => kb.unassigned, pruneWaiting)
</script>

<template>
  <section
    v-show="kb.open"
    id="kb-view"
    class="main-view kb-view"
    data-testid="kb-view"
    aria-labelledby="kb-title"
    :data-pane="kb.pane"
    :data-loaded="kb.loaded"
    @keydown="onKey"
  >
    <header class="view-head">
      <h2 id="kb-title" ref="heading" tabindex="-1"><Icon name="layers" />{{ t('kb.title') }}</h2>
      <div class="actions">
        <button v-tip="withKeys(t('kb.close'), 'knowledge')" type="button" class="btn btn-sm btn-quiet" data-testid="kb-close" @click="close()">
          <Icon name="x" />{{ t('kb.close') }}
        </button>
      </div>
    </header>
    <p class="muted view-intro">{{ t('kb.intro') }}</p>
    <!-- The view shows the active core's systems: it names that core when things name their core (cores.ts). -->
    <p v-if="coreTag(t, app.state?.active_core)" class="panel-core" data-testid="kb-core" :data-core="app.state?.active_core">
      <Icon name="server" /><span>{{ t('cores.tag.line', { core: coreTag(t, app.state?.active_core) }) }}</span>
    </p>
    <p v-if="kb.problem" class="message" data-tone="danger" role="alert" data-testid="kb-problem">
      <Icon name="alert" /><span>{{ kbErrorText(t, te, kb.problem) }}</span>
    </p>
    <p v-else-if="kb.overviewProblem" class="message" data-tone="warning" data-testid="kb-overview-problem">
      <Icon name="alert" /><span>{{ t('kb.overviewProblem', { reason: kbErrorText(t, te, kb.overviewProblem) }) }}</span>
    </p>

    <LoadingState v-if="!kb.loaded" class="kb-loading" :label="t('common.loading')" :text="t('common.loading')" />
    <EmptyState v-else-if="nothing" icon="layers" testid="kb-none">
      {{ t('kb.none.title') }}
      <template #hint>{{ t('kb.none.hint') }}</template>
    </EmptyState>

    <div v-else-if="!kb.problem" class="kb-layout">
      <!-- The list: systems with their hosts, then the hosts without a system. -->
      <nav ref="list" class="kb-list" :aria-label="t('kb.list.label')" data-testid="kb-list">
        <section class="kb-group" aria-labelledby="kb-systems-title">
          <h3 id="kb-systems-title" class="kb-group-title">{{ t('kb.list.systems') }} <span class="muted">{{ kb.systems.length }}</span></h3>
          <p v-if="!kb.systems.length" class="field-hint kb-group-empty" data-testid="kb-systems-none">{{ t('kb.list.noSystems') }}</p>
          <ul v-else class="kb-items">
            <li v-for="s in kb.systems" :key="s.id">
              <button
                type="button"
                class="kb-item"
                data-kb-item
                data-testid="kb-system"
                :data-id="s.id"
                :aria-current="current({ kind: 'system', id: s.id }) ? 'true' : undefined"
                @click="show({ kind: 'system', id: s.id })"
              >
                <Icon name="layers" />
                <span class="kb-item-text">
                  <span class="kb-item-name" data-testid="kb-system-name">{{ s.name }}</span>
                  <span class="kb-item-line">{{ systemLine(s) }}</span>
                </span>
                <code class="kb-item-tag">{{ s.prefix }}</code>
              </button>
              <ul v-if="s.hosts.length" class="kb-items kb-subitems">
                <li v-for="h in s.hosts" :key="h.host_id">
                  <button
                    v-tip="cloneTip(h)"
                    type="button"
                    class="kb-item kb-item-host"
                    data-kb-item
                    data-testid="kb-host"
                    aria-keyshortcuts="Control+Shift+O"
                    :data-id="h.host_id"
                    :data-system="s.id"
                    :data-systems="h.system_ids.length"
                    :data-clones="h.duplicate_of?.length || undefined"
                    :aria-current="currentHost(h.host_id, s.id) ? 'true' : undefined"
                    @click="show({ kind: 'host', id: h.host_id }, s.id)"
                  >
                    <Icon name="server" />
                    <span class="kb-item-text">
                      <span class="kb-item-name">{{ hostLabel(h) }}<Icon v-if="h.duplicate_of?.length" name="copy" class="kb-clone-mark" data-testid="kb-host-clone" /></span>
                      <span class="kb-item-line">{{ hostLine(h, s.id) }}</span>
                    </span>
                  </button>
                </li>
              </ul>
            </li>
          </ul>
        </section>
        <section class="kb-group" aria-labelledby="kb-unassigned-title" data-testid="kb-unassigned">
          <h3 id="kb-unassigned-title" class="kb-group-title">{{ t('kb.list.unassigned') }} <span class="muted">{{ kb.unassigned.length }}</span></h3>
          <p v-if="!kb.unassigned.length" class="field-hint kb-group-empty" data-testid="kb-unassigned-none">{{ t('kb.list.noUnassigned') }}</p>
          <ul v-else class="kb-items">
            <li v-for="h in kb.unassigned" :key="h.host_id">
              <button
                v-tip="cloneTip(h)"
                type="button"
                class="kb-item kb-item-host"
                data-kb-item
                data-testid="kb-unassigned-host"
                aria-keyshortcuts="Control+Shift+O"
                :data-id="h.host_id"
                :data-clones="h.duplicate_of?.length || undefined"
                :aria-current="current({ kind: 'host', id: h.host_id }) ? 'true' : undefined"
                @click="show({ kind: 'host', id: h.host_id })"
              >
                <Icon name="server" />
                <span class="kb-item-text">
                  <span class="kb-item-name">{{ hostLabel(h) }}<Icon v-if="h.duplicate_of?.length" name="copy" class="kb-clone-mark" data-testid="kb-host-clone" /></span>
                  <span class="kb-item-line">{{ hostLine(h, null) }}</span>
                </span>
                <StatusBadge v-if="isNew(h.host_id)" tone="info" data-testid="kb-host-new">{{ t('kb.list.new') }}</StatusBadge>
              </button>
            </li>
          </ul>
        </section>
      </nav>

      <!-- The detail of the item that is shown. -->
      <section v-if="sel && (selSystem || selHost)" class="kb-detail" aria-labelledby="kb-detail-title" data-testid="kb-detail" :data-kind="sel.kind" :data-id="sel.id">
        <button type="button" class="btn btn-sm btn-quiet kb-back" data-testid="kb-back" @click="backToList()">
          <Icon name="chevronLeft" />{{ t('kb.detail.back') }}
        </button>
        <header class="kb-detail-head">
          <h3 id="kb-detail-title" ref="detailHeading" tabindex="-1" data-testid="kb-detail-title">
            <Icon :name="selSystem ? 'layers' : 'server'" />{{ selName }}
          </h3>
          <dl class="facts kb-ident" data-testid="kb-ident">
            <template v-if="selSystem">
              <dt>{{ t('registry.system.prefix') }}</dt>
              <dd><code>{{ selSystem.prefix }}</code></dd>
              <dt>{{ t('registry.system.area') }}</dt>
              <dd><code v-if="selSystem.area">{{ selSystem.area }}</code><span v-else class="muted">{{ t('registry.system.noArea') }}</span></dd>
              <dt>{{ t('registry.system.created') }}</dt>
              <dd v-if="selSystem.added_by_agent" data-testid="kb-added">{{ addedText(selSystem.added_by_agent) }}</dd>
              <dd v-else>{{ t('registry.system.createdBy', { time: when(selSystem.created_at), user: selSystem.created_by }) }}</dd>
            </template>
            <template v-else-if="selHost">
              <template v-if="selHost.address">
                <dt>{{ t('registry.host.address') }}</dt>
                <dd><code>{{ selHost.address }}</code></dd>
              </template>
              <dt>{{ t('registry.host.id') }}</dt>
              <dd><code :title="selHost.host_id">{{ selHost.short_id || shortId(selHost.host_id) }}</code></dd>
              <template v-if="selHost.added_by_agent || selHost.connected === false">
                <dt>{{ t('registry.added.term') }}</dt>
                <dd data-testid="kb-added" :data-connected="selHost.connected !== false">
                  <StatusBadge v-if="selHost.connected === false" tone="warning" data-testid="kb-not-connected">{{ t('registry.added.notConnected') }}</StatusBadge>
                  {{ selHost.added_by_agent ? addedText(selHost.added_by_agent) : '' }}
                </dd>
              </template>
              <!-- Nobody has seen a host that was only written down. -->
              <template v-if="selHost.connected !== false">
                <dt>{{ t('registry.host.seen') }}</dt>
                <dd>{{ t('registry.host.seenSpan', { first: when(selHost.first_seen), last: when(selHost.last_seen) }) }}</dd>
              </template>
              <dt class="kb-reach-term">{{ t('kb.reach.title') }}</dt>
              <dd class="kb-reach" data-testid="kb-reach" :data-count="selReach.length">
                <span v-if="!selReach.length" class="muted">{{ t('kb.reach.none') }}</span>
                <ul v-else class="kb-reach-list">
                  <li v-for="r in selReach" :key="r.instance" data-testid="kb-reach-core" :data-instance="r.instance" :data-here="r.here || undefined">
                    <span class="kb-reach-name">
                      <Icon name="server" />
                      <template v-if="r.name">{{ r.name }} <code class="kb-reach-where">{{ r.where }}</code></template>
                      <code v-else>{{ r.where }}</code>
                      <StatusBadge v-if="r.here" tone="info" data-testid="kb-reach-here">{{ t('kb.reach.here') }}</StatusBadge>
                    </span>
                    <span class="muted kb-reach-when">{{ t('kb.reach.last', { time: when(r.last_connected) }) }}</span>
                  </li>
                </ul>
              </dd>
              <template v-if="hostEntry(selHost.host_id)?.last_collected">
                <dt>{{ t('kb.detail.lastCollected') }}</dt>
                <dd>{{ when(hostEntry(selHost.host_id)!.last_collected) }}</dd>
              </template>
              <template v-if="selClones.length">
                <dt class="kb-clones-term"><Icon name="copy" class="kb-clone-mark" />{{ t('kb.clones.title') }}</dt>
                <dd class="kb-clones" data-testid="kb-clones" :data-count="selHost.duplicate_of.length">
                  <p v-for="g in selClones" :key="g.clause" :data-clause="g.clause">
                    <i18n-t :keypath="`kb.clones.${g.clause}`" tag="span" scope="global">
                      <template #hosts>
                        <template v-for="(p, i) in cloneNames(g)" :key="i">
                          <button
                            v-if="p.type === 'element' && hostRow(g.hosts[p.index]!.id)"
                            type="button"
                            class="btn-link"
                            data-testid="kb-clone-link"
                            :data-id="g.hosts[p.index]!.id"
                            @click="showClone(g.hosts[p.index]!.id)"
                          >{{ p.value }}</button>
                          <template v-else>{{ p.value }}</template>
                        </template>
                      </template>
                    </i18n-t>
                  </p>
                  <p class="field-hint">{{ t('kb.clones.hint') }}</p>
                </dd>
              </template>
            </template>
          </dl>
          <!-- A system's one action of the registry: deleting it, small and quiet (it is rare and cannot be undone). -->
          <div v-if="selSystem" class="actions kb-system-actions">
            <button type="button" class="btn btn-sm btn-quiet" aria-haspopup="dialog" data-testid="kb-system-delete" @click="askDelete(selSystem)">
              <Icon name="trash" />{{ t('kb.delete.open') }}
            </button>
          </div>
          <div v-if="selHost" ref="detailActions" class="actions">
            <button
              v-tip="withKeys(t('connect.action.connectHost'), 'connect')"
              type="button"
              class="btn"
              :class="{ 'btn-primary': hostSystems.length }"
              aria-haspopup="dialog"
              aria-keyshortcuts="Control+Shift+O"
              data-testid="kb-connect"
              @click="openConnect(selHost.host_id)"
            >
              <Icon name="plug" />{{ t('connect.action.connectHost') }}
            </button>
            <button v-if="!hostSystems.length" type="button" class="btn btn-primary" aria-haspopup="dialog" data-testid="kb-choose-system" @click="chooseSystem(selHost)">
              <Icon name="layers" />{{ t('kb.detail.choose') }}
            </button>
            <button v-else type="button" class="btn" aria-haspopup="dialog" data-testid="kb-add-system" @click="chooseSystem(selHost)">
              <Icon name="layers" />{{ t('kb.detail.add') }}
            </button>
          </div>
        </header>
        <p v-if="selHost && !hostSystems.length" class="message" data-tone="info" data-testid="kb-no-system">
          <Icon name="info" /><span>{{ t('kb.detail.noSystem') }}</span>
        </p>
        <!-- The systems of the host: each a way to the system and its own "take out of". -->
        <section v-if="selHost && hostSystems.length" class="kb-placements" aria-labelledby="kb-placements-title" data-testid="kb-placements" :data-count="hostSystems.length">
          <h4 id="kb-placements-title" class="kb-placements-title">{{ t('kb.placements.title') }} <span class="muted">{{ hostSystems.length }}</span></h4>
          <ul class="kb-placement-list">
            <li v-for="p in hostSystems" :key="p.id" class="kb-placement" data-testid="kb-placement" :data-system="p.id">
              <span class="kb-placement-name">
                <Icon name="layers" />
                <button type="button" class="btn-link" data-testid="kb-host-system-link" @click="show({ kind: 'system', id: p.id })">{{ p.name }}</button>
                <code v-if="p.prefix" class="kb-item-tag">{{ p.prefix }}</code>
              </span>
              <button type="button" class="btn btn-sm" :aria-disabled="busy" aria-describedby="kb-placements-hint" data-testid="kb-unassign" :data-system="p.id" @click="unassign(selHost, p)">
                {{ t('kb.detail.unassign', { system: p.name }) }}
              </button>
            </li>
          </ul>
          <p id="kb-placements-hint" class="field-hint">{{ t('kb.placements.hint') }}</p>
        </section>
        <AccessList v-if="selHost" :key="selHost.host_id" :host="selHost" />
        <p v-if="status" class="message" :data-tone="status.tone" role="status" data-testid="kb-status"><Icon :name="status.tone === 'danger' ? 'alert' : 'check'" /><span>{{ status.text }}</span></p>

        <div ref="tablist" class="kb-tabs" role="tablist" :aria-label="t('kb.tabs.label')" data-testid="kb-tabs">
          <button
            v-for="tab in KB_TABS"
            :id="`kb-tab-${tab}`"
            :key="tab"
            type="button"
            role="tab"
            class="kb-tab"
            :data-tab="tab"
            :data-testid="`kb-tab-${tab}`"
            :aria-selected="kb.tab === tab"
            @click="selectTab(tab)"
          >
            {{ t(`kb.tabs.${tab}`) }}<span v-if="tab === 'notes' && notesCount" class="count">{{ notesCount }}</span><span
              v-if="tab === 'facts' && conflictCount"
              class="count kb-tab-conflicts"
              data-testid="kb-tab-conflicts"
            ><Icon name="alert" /><span class="visually-hidden">{{ t('kb.facts.countConflicts', { n: conflictCount }) }}</span><span aria-hidden="true">{{ conflictCount }}</span></span>
          </button>
        </div>

        <!-- The document -->
        <div v-show="kb.tab === 'document'" id="kb-panel-document" class="kb-panel" role="tabpanel" aria-labelledby="kb-tab-document" data-testid="kb-document" :data-exists="kb.doc?.exists">
          <LoadingState v-if="kb.detailLoading && !kb.doc" :label="t('common.loading')" />
          <p v-else-if="kb.docProblem" class="message" data-tone="danger" data-testid="kb-document-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, kb.docProblem) }}</span></p>
          <template v-else-if="kb.doc && kb.doc.exists && kb.doc.text !== null">
            <div class="kb-doc-meta">
              <p class="muted" data-testid="kb-document-time">{{ t('kb.document.generated', { time: when(kb.doc.generated_at), size: formatSize(kb.doc.bytes) }) }}</p>
              <p class="kb-doc-path"><span class="muted">{{ t('kb.document.file') }}</span> <code data-testid="kb-document-path">{{ kb.doc.path }}</code></p>
              <div class="segmented" role="group" :aria-label="t('kb.document.showAs')">
                <span class="muted" aria-hidden="true">{{ t('kb.document.showAs') }}</span>
                <span class="segmented-buttons">
                  <button type="button" class="btn btn-sm" :aria-pressed="!plain" data-testid="kb-document-formatted" @click="plain = false"><Icon name="check" />{{ t('kb.document.formatted') }}</button>
                  <button type="button" class="btn btn-sm" :aria-pressed="plain" data-testid="kb-document-plain" @click="plain = true"><Icon name="check" />{{ t('kb.document.plain') }}</button>
                </span>
              </div>
            </div>
            <p v-if="kb.doc.redacted" class="message" data-tone="info" data-testid="kb-document-redacted"><Icon name="key" /><span>{{ t('kb.document.redacted', { n: kb.doc.redacted }) }}</span></p>
            <pre v-if="plain" class="kb-source" tabindex="0" :aria-label="t('kb.document.plain')" data-testid="kb-document-text">{{ kb.doc.text }}</pre>
            <KbMarkdown v-else :text="kb.doc.text" :level="4" :table-label="t('kb.document.table')" data-testid="kb-document-text" />
          </template>
          <EmptyState v-else-if="kb.doc" icon="book" testid="kb-document-none">
            {{ t('kb.document.none') }}
            <template #hint>{{ t('kb.document.noneHint') }} <code class="kb-doc-path-inline">{{ kb.doc.path }}</code></template>
          </EmptyState>
        </div>

        <!-- The facts as data -->
        <div v-show="kb.tab === 'facts'" id="kb-panel-facts" class="kb-panel" role="tabpanel" aria-labelledby="kb-tab-facts" data-testid="kb-facts">
          <KbFacts />
        </div>

        <!-- The notes -->
        <div v-show="kb.tab === 'notes'" id="kb-panel-notes" class="kb-panel" role="tabpanel" aria-labelledby="kb-tab-notes" data-testid="kb-notes">
          <KbNotes />
        </div>

        <!-- The settings of the collection -->
        <div v-show="kb.tab === 'collection'" id="kb-panel-collection" class="kb-panel" role="tabpanel" aria-labelledby="kb-tab-collection" data-testid="kb-collection">
          <KbCollection @show-system="(id: string) => show({ kind: 'system', id })" />
        </div>
      </section>
      <div v-else class="kb-detail kb-detail-none">
        <EmptyState icon="layers" testid="kb-detail-none">{{ t('kb.detail.none') }}</EmptyState>
      </div>
    </div>
  </section>
  <HostSystemDialog v-if="registry.dialog" :key="registry.dialog.key" />
  <SystemDeleteConfirm v-if="deleting" :key="deleting.id" :system="deleting" @cancel="deleting = null" @deleted="deleted" />
</template>
