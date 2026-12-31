<script setup lang="ts">
// The "Systems" view: the registry of this workstation (systems with their hosts, and the hosts without a system) and
// what the knowledge base holds about each (src-tauri/src/registry.rs, src-tauri/src/kb_view.rs). Like the audit and
// incidents views it has a tab of its own (workspace.ts); its X, or Escape, closes it.
//
// Two panes, master and detail (there is no guide for the pattern; it is a list of buttons and a region):
//   - the list (KbList.vue), with a field that finds an item; it has the keyboard when the view opens;
//   - the page of the item that is shown, in the order in which it is needed (job-7qhx.23): what it is and where (the
//     address, the systems), Connect, what needs attention (no system yet, duplicate keys); then the host's ways in
//     (AccessList.vue) or the system's hosts (KbMembers.vue); the open issues (OpenIssues.vue); the notes, the newest first (KbNotes.vue); what is
//     known, in groups by what it is about, with an overview over them and the sources and the file agents read under them
//     (KbDescription.vue); and at the end, closed, "Manage" with the host's systems, the settings of the collection and the
//     history (KbManage.vue).
// A Kubernetes cluster or a cloud account is a host's row in the registry's lists (`kind`) and has a page of its own order
// (targets.ts has what only they have): how it is reached and the state of its login (TargetWays.vue), the web panels inside it (TargetWebPages.vue), its systems with the
// part that is theirs (TargetPlacements.vue), the notes, the collection with its button (TargetCollection.vue), then the same end. A
// production mark that its name suggested is a question on its page, without effect until the person answers.
// Rare actions on the item (edit, add to a system, delete) are in the menu beside Connect.
// A compact window shows one pane at a time, with a way back to the list.
//
// "Add system" and "Add host" stand in the head of the view and in its empty state: a person writes both down without
// a connection (SystemForm.vue, HostForm.vue). The dialogs on an item are opened through kb-dialogs.ts and shown here.
//
// This component also hosts what the registry asks of the user, because it lives as long as the workspace: the
// notification of a new host (it never opens the question by itself: an agent is connecting at that moment) and the
// question itself, HostSystemDialog.vue, opened from the notification or from here; App.vue shows it.
import { computed, nextTick, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { AddedByAgent, AddedByPerson, HostDeleted, HostRow, SystemDeleted, SystemHead, SystemRow, Target } from '../kb-api'
import { coreTag } from '../cores'
import { app } from '../state'
import { closeKb, docId, followScope, hostRow, isHost, kb, reloadKb, selectTarget, systemRow, targetInScope } from '../kb'
import { closeKbDialog, kbDialogs, openKbDialog } from '../kb-dialogs'
import { cloneGroups, listParts } from '../clones'
import { authorText, kbErrorText, shortId, when } from '../kb-text'
import { withKeys } from '../keyboard'
import { notify, withdraw } from '../notify'
import { moves } from '../motion'
import { closeView, ui } from '../panels'
import { keepSystemLocal, hostAddress, hostName, openHostDialog, pruneWaiting, registry, seenAdded, showInKb } from '../registry'
import { focusActiveTerminal } from '../workspace'
import { openConnect } from '../access'
import { chosen, hasWorkspaces, rowById, scope, workspacePath } from '../workspace-scope'
import { followTargets, kindText, linkable, setProduction, targetIcon, targetRow, targets } from '../targets'
import type { LinkAnswer, TargetDeleted, TargetRow } from '../targets-api'
import { asApiError } from '../api'
import AccessList from './AccessList.vue'
import WaitingAddresses from './WaitingAddresses.vue'
import HostDelete from './HostDelete.vue'
import HostForm from './HostForm.vue'
import KbDescription from './KbDescription.vue'
import KbList from './KbList.vue'
import KbManage from './KbManage.vue'
import KbMembers from './KbMembers.vue'
import KbNotes from './KbNotes.vue'
import KbTargets from './KbTargets.vue'
import OpenIssues from './OpenIssues.vue'
import SystemDeleteConfirm from './SystemDeleteConfirm.vue'
import SystemForm from './SystemForm.vue'
import TagList from './ui/TagList.vue'
import TargetCollection from './TargetCollection.vue'
import TargetDelete from './TargetDelete.vue'
import TargetLink from './TargetLink.vue'
import TargetPlace from './TargetPlace.vue'
import TargetPlacements from './TargetPlacements.vue'
import TargetWays from './TargetWays.vue'
import TargetWebPages from './TargetWebPages.vue'
import WorkspaceMove from './WorkspaceMove.vue'
import EmptyState from './ui/EmptyState.vue'
import PlainText from './ui/PlainText.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import HostAddressSplit from './HostAddressSplit.vue'
import HostMerge from './HostMerge.vue'
import HostMove from './HostMove.vue'
import type { HostMerged } from '../host-merge'
import { twoNames, type MergedView } from '../host-merge-rules'
import { plain } from '../excerpt-lines'
import type { HostMoved } from '../host-move'
import { systemWords, workspaceOfSystem } from '../system-place'
import HostQuestion from './HostQuestion.vue'
import { hostQuestionKey, hostQuestionsAbout } from '../host-questions'
import { useViewKeyboard } from '../view-keyboard'
import RowMenu, { type RowAction } from './ui/RowMenu.vue'
import StatusBadge from './ui/StatusBadge.vue'

const { t, te, locale } = useI18n()
const heading = ref<HTMLElement | null>(null)
const detailHeading = ref<HTMLElement | null>(null)
const detail = ref<HTMLElement | null>(null)
const list = ref<InstanceType<typeof KbList> | null>(null)

const nothing = computed(() => kb.loaded && !kb.problem && !kb.systems.length && !kb.unassigned.length)
const sel = computed(() => kb.selected)
const selSystem = computed<SystemRow | undefined>(() => (sel.value?.kind === 'system' ? systemRow(sel.value.id) : undefined))
const selRow = computed<HostRow | undefined>(() => (sel.value?.kind === 'host' ? hostRow(sel.value.id) : undefined))
const selHost = computed(() => (selRow.value && isHost(selRow.value) ? selRow.value : undefined))
/** A cluster or an account: its row in the registry, and what targets.ts knows of it once it is read. */
const selOther = computed(() => (selRow.value && !isHost(selRow.value) ? selRow.value : undefined))
const selTarget = computed(() => (selOther.value ? targetRow(selOther.value.host_id) : undefined))
const selName = computed(() => (selSystem.value ? selSystem.value.name : (selTarget.value?.label ?? (selRow.value ? hostName(selRow.value) : ''))))
/** The systems of the shown host, in placement order; one the registry no longer names shows its identifier. */
const hostSystems = computed(() => (selRow.value?.system_ids ?? []).map((id) => systemRow(id) ?? { id, name: shortId(id) }))
/** The hosts that share a key with the shown host, by the keys they share. */
/** Questions about this host that wait under the view's lower edge; one line there leads to the first of them. */
const questionsBelow = reactive(new Set<string>())
const leading = computed(() => (selHost.value ? hostQuestionsAbout(selHost.value.host_id).map(hostQuestionKey).find((key) => questionsBelow.has(key)) : undefined))
const selClones = computed(() => cloneGroups(selHost.value?.duplicate_of))
const cloneNames = (g: { hosts: { name: string }[] }) => listParts(locale.value, g.hosts.map((x) => x.name))

/** Who wrote the item down, while nobody has connected to it (a system an agent added keeps it): an agent with its reason
 *  in its own words, or a person. Afterwards it is in the history under "Manage". */
const addedText = computed(() => {
  const row: { added_by_agent?: AddedByAgent | null; added_by_person?: AddedByPerson | null } | undefined = selSystem.value ?? (selHost.value?.connected === false ? selHost.value : selOther.value?.added_by_agent ? selOther.value : undefined)
  if (row?.added_by_agent) return t('registry.added.by', { agent: row.added_by_agent.agent, time: when(row.added_by_agent.at), why: row.added_by_agent.why })
  if (row?.added_by_person) return t('registry.added.byPerson', { user: row.added_by_person.user, time: when(row.added_by_person.at) })
  return ''
})

/** What agents merged into the shown host in this login, the latest first. */
const mergedHere = computed(() => (selHost.value ? registry.merged.map((m) => m.view).filter((m) => m.kept.host_id === selHost.value!.host_id).reverse().slice(0, 3) : []))
const mergedNames = (m: MergedView) => twoNames({ name: hostName(m.kept), short: m.kept.short_id }, { name: m.absorbed.label, short: m.absorbed.short_id })
const mergedBy = (m: MergedView) => (m.agent ? authorText(t, te, m.agent) : '')

// ---- opening, closing, the keyboard

function close(): void {
  // A tab like any other: the keyboard goes to the tab shown next (workspace.ts `focusActiveTerminal`).
  closeView('kb')
  requestAnimationFrame(() => requestAnimationFrame(() => focusActiveTerminal()))
}

function onKey(e: KeyboardEvent): void {
  if (e.key !== 'Escape' || e.defaultPrevented) return
  if ((e.target as HTMLElement).closest('dialog, [popover]')) return
  e.preventDefault()
  close()
}

/** The keyboard goes to the field that finds an item; to the heading while there is no list, or an item covers it. */
function focusStart(): void {
  if (!list.value?.focusFilter()) heading.value?.focus()
}

/** After a failed reading. The button goes with the message when it succeeds, and the keyboard goes on to the list. */
async function readAgain(): Promise<void> {
  if (kb.loading) return
  await reloadKb()
  if (kb.problem) return
  await nextTick()
  if (document.activeElement === document.body) focusStart()
}

watch(
  () => kb.open,
  (open) => {
    if (!open) return
    kb.filter = ''
    seenAdded()
    void reloadKb().then(async () => {
      pruneWaiting()
      // The first reading brings the list: the keyboard goes on to it, unless the person moved it meanwhile.
      await nextTick()
      if (document.activeElement === heading.value) focusStart()
    })
  },
  { immediate: true },
)
useViewKeyboard('kb', focusStart)
onBeforeUnmount(() => closeKb())
followTargets()

/** Shows an item (a host as listed under `via`). In a compact window the page replaces the list, and after a search the
 *  person is done with the list: then the keyboard goes to the page's heading. */
function show(target: Target, via: string | null = null, found = false): void {
  selectTarget(target, via)
  void nextTick(() => {
    if (found || !document.querySelector('.kb-pane')?.getClientRects().length) detailHeading.value?.focus()
  })
}

// The page of another item comes in as one thing. What is known about it follows when it is read (KbDescription.vue).
watch(
  () => kb.selected && docId(kb.selected),
  (id, before) => {
    if (id && before && moves()) void nextTick(() => detail.value?.animate([{ opacity: 0.2 }, { opacity: 1 }], { duration: 150, easing: 'ease-out' }))
  },
)

/** Another item is shown from the page itself: what was pressed is gone, so the keyboard goes to the new heading. */
function shown(): void {
  if (detail.value) detail.value.scrollTop = 0
  void nextTick(() => detailHeading.value?.focus())
}
function follow(target: Target): void {
  closeKbDialog()
  selectTarget(target)
  shown()
}

function backToList(): void {
  kb.pane = 'list'
  void nextTick(() => list.value?.focusList())
}

// ---- workspaces (workspace-scope.ts)

// The workspace filter moved, or the scope itself changed: the list keeps its place, the page follows only when it has to.
watch(
  () => chosen.kb.value?.id,
  () => followScope(),
)
/** Where the shown item is: a system in one workspace or none; a host in those of its systems, or in its own. */
const selWorkspaces = computed<string[]>(() => {
  if (!hasWorkspaces()) return []
  return (selSystem.value ? [selSystem.value.workspace] : (selRow.value?.workspaces ?? [])).filter((id): id is string => Boolean(rowById(id)))
})
/** The person came to an item that the list leaves out (from the audit, an issue, a notification). */
const selOutside = computed(() => Boolean(chosen.kb.value && sel.value && (selSystem.value || selRow.value) && !targetInScope(sel.value)))

function workspaceMoved(to: string | null): void {
  const name = selName.value
  closeKbDialog()
  void reloadKb()
  kb.status = { tone: 'info', text: to ? t('workspaces.move.done', { name, workspace: workspacePath(to) }) : t('workspaces.move.doneNone', { name }) }
}
const moveAction = (what: { system?: SystemRow; host?: HostRow }): RowAction[] =>
  hasWorkspaces() ? [{ label: t('workspaces.move.open'), icon: 'workspace', testid: 'kb-move-workspace', dialog: true, run: () => openKbDialog({ kind: 'workspace-move', ...what }) }] : []

// ---- the actions on the shown item

const actions = computed<RowAction[]>(() => {
  const system = selSystem.value
  if (system)
    return [
      { label: t('kb.system.edit'), icon: 'sliders', testid: 'kb-system-edit', dialog: true, run: () => openKbDialog({ kind: 'system-form', system }) },
      ...moveAction({ system }),
      { label: t(system.deleted_on_server ? 'kb.delete.copyOpen' : 'kb.delete.open'), icon: 'trash', testid: 'kb-system-delete', dialog: true, apart: true, run: () => openKbDialog({ kind: 'system-delete', system }) },
    ]
  const target = selTarget.value
  if (target) {
    const marked = target.production === 'confirmed'
    return [
      ...(target.production === 'suggested' ? [] : [{ label: t(marked ? 'targets.production.remove' : 'targets.production.mark'), icon: 'check' as const, testid: 'target-production-set', run: () => void production(target, !marked) }]),
      ...(selOther.value && !selOther.value.system_ids.length ? moveAction({ host: selOther.value }) : []),
      { label: t('targets.delete.open'), icon: 'trash', testid: 'target-delete-open', dialog: true, apart: target.production !== 'suggested', run: () => openKbDialog({ kind: 'target-delete', target }) },
    ]
  }
  const host = selHost.value
  if (!host) return []
  return [
    { label: t('kb.host.edit'), icon: 'sliders', testid: 'kb-host-edit', dialog: true, run: () => openKbDialog({ kind: 'host-form', host, systemId: null }) },
    { label: t(host.system_ids.length ? 'kb.detail.add' : 'kb.detail.choose'), icon: 'layers', testid: 'kb-host-place', dialog: true, run: () => openHostDialog(host) },
    ...(host.system_ids.length ? [{ label: t('hostMove.open'), icon: 'arrowRight' as const, testid: 'kb-host-move', dialog: true, run: () => openKbDialog({ kind: 'host-move', hosts: [host], from: kb.via && host.system_ids.includes(kb.via) ? kb.via : host.system_ids[0]! }) }] : moveAction({ host })),
    { label: t('hostMerge.open'), icon: 'merge', testid: 'kb-host-merge', dialog: true, run: () => openKbDialog({ kind: 'host-merge', host }) },
    ...(host.addresses.length > 1 ? [{ label: t('addressSplit.open'), icon: 'copy' as const, testid: 'kb-address-split', dialog: true, run: () => openKbDialog({ kind: 'address-split', host }) }] : []),
    { label: t('kb.hostDelete.open'), icon: 'trash', testid: 'kb-host-delete', dialog: true, apart: true, run: () => openKbDialog({ kind: 'host-delete', host }) },
  ]
})

/** The copy of a system that was deleted on the server stays, as a local one. */
const keeping = ref(false)
async function keepLocal(system: SystemRow): Promise<void> {
  if (keeping.value) return
  keeping.value = true
  kb.status = null
  try {
    await keepSystemLocal(system.id)
    kb.status = { tone: 'info', text: t('kb.gone.keptDone', { name: system.name }) }
  } catch (e) {
    kb.status = { tone: 'danger', text: kbErrorText(t, te, asApiError(e)) }
  } finally {
    keeping.value = false
  }
  // The buttons of the question are gone with it.
  await nextTick()
  if (document.activeElement === document.body) detailHeading.value?.focus()
}

const later = (yes: boolean) => (yes ? ` ${t('kb.detail.documentsLater')}` : '')

/** A system or a host was written down or changed: it is shown, and its page says what happened. */
function systemSaved(system: SystemHead, added: boolean, documentLater: boolean, renamed = 0): void {
  follow({ kind: 'system', id: system.id })
  kb.status = { tone: 'info', text: t(added ? 'kb.system.added' : 'kb.system.changed', { name: system.name }) + (renamed ? ` ${t('kb.system.renamed', { n: renamed })}` : '') + later(documentLater) }
}
function hostSaved(host: HostRow, added: boolean, documentLater: boolean): void {
  follow({ kind: 'host', id: host.host_id })
  kb.status = { tone: 'info', text: t(added ? 'kb.host.added' : 'kb.host.changed', { host: hostName(host) }) + later(documentLater) }
}

// ---- clusters and accounts

/** The person's answer about production; the mark of the whole record. A suggestion they decline does not come back. */
async function production(target: TargetRow, on: boolean): Promise<void> {
  try {
    await setProduction(target.record_id, null, on)
    kb.status = { tone: 'info', text: t(on ? 'targets.production.on' : 'targets.production.off', { name: target.label }) }
  } catch (e) {
    kb.status = { tone: 'danger', text: kbErrorText(t, te, asApiError(e)) }
  }
  // The buttons of the question are gone with it.
  await nextTick()
  if (document.activeElement === document.body) detailHeading.value?.focus()
}

function targetLinked(a: Extract<LinkAnswer, { state: 'linked' }>): void {
  const again = kbDialogs.open?.kind === 'target-link' && kbDialogs.open.context !== null
  follow({ kind: 'host', id: a.record.record_id })
  const name = a.record.label
  kb.status = { tone: 'info', text: t(a.created ? 'targets.link.doneNew' : again ? 'targets.link.doneAgain' : 'targets.link.doneKnown', { name }) + (a.placement === 'already' ? ` ${t('targets.link.already')}` : '') }
}
function targetPlaced(row: TargetRow, system: { id: string; name: string }, added: boolean): void {
  // From the system's page the person stays there: the cluster is in its list now.
  if (selSystem.value) closeKbDialog()
  else follow({ kind: 'host', id: row.record_id })
  kb.status = { tone: 'info', text: t(added ? 'targets.place.done' : 'targets.place.changed', { name: row.label, system: system.name }) }
}
async function targetDeleted(r: TargetDeleted, name: string): Promise<void> {
  closeKbDialog()
  registry.added = registry.added.filter((x) => x.target.id !== r.record)
  const left = r.problems.length > 0 || r.issues_failed > 0
  notify({ key: `target-deleted-${r.record}`, tone: left ? 'warning' : 'info', icon: left ? 'alert' : 'check', title: t('kb.hostDelete.done', { name }), text: left ? t('kb.hostDelete.left') : undefined, timeout: left ? undefined : 12000, testid: 'toast-target-deleted' })
  await toList()
}

/** After a deletion the page of the item is gone: the keyboard goes to the list. */
async function toList(): Promise<void> {
  await nextTick()
  requestAnimationFrame(() => list.value?.focusList() || heading.value?.focus())
}

async function systemDeleted(r: SystemDeleted, others: boolean): Promise<void> {
  const gone = kbDialogs.open?.kind === 'system-delete' ? kbDialogs.open.system : null
  const name = gone ? gone.name : shortId(r.system)
  closeKbDialog()
  const parts: string[] = []
  if (r.unassignedHosts.length) parts.push(t('kb.delete.doneHosts', { n: r.unassignedHosts.length }))
  const what = r.removed.knowledge && r.removed.issues ? 'doneBoth' : r.removed.knowledge ? 'doneKnowledge' : r.removed.issues ? 'doneIssues' : null
  if (what) parts.push(t(`kb.delete.${what}`))
  if (others) parts.push(t('kb.delete.doneOthers'))
  notify({ key: `system-deleted-${r.system}`, tone: 'info', icon: 'check', title: t(gone?.deleted_on_server ? 'kb.delete.copyDone' : 'kb.delete.done', { name }), text: parts.join(' ') || undefined, timeout: 12000, testid: 'toast-system-deleted' })
  await toList()
}

/** The hosts are in another system now: its page is shown, with one sentence about what went there. */
async function hostsMoved(done: HostMoved): Promise<void> {
  closeKbDialog()
  await reloadKb()
  follow({ kind: 'system', id: done.to.id })
  const place = workspaceOfSystem(t, done.to.id)
  kb.status = { tone: 'info', text: t('hostMove.done', { system: place ? `${done.to.name} (${place})` : done.to.name, hosts: done.moved.hosts, notes: done.moved.notes, issues: done.moved.issues.length }) + later(Boolean(done.document_error)) }
}

/** The address is a host of its own now: its page is shown, since it has a name and a system to get. */
async function addressSplit(hostId: string, address: string): Promise<void> {
  closeKbDialog()
  await reloadKb()
  follow({ kind: 'host', id: hostId })
  kb.status = { tone: 'info', text: t('addressSplit.done', { address }) }
}

/** The two records are one: the page of the kept host says what came to it. */
async function hostMerged(done: HostMerged, absorbed: string): Promise<void> {
  closeKbDialog()
  await reloadKb()
  follow({ kind: 'host', id: done.host.host_id })
  registry.followed = null
  const { moved, issues } = done
  const parts = [t('hostMerge.done', { absorb: absorbed, facts: moved.facts + moved.agent_facts, notes: moved.notes })]
  if (issues?.moved) parts.push(t('hostMerge.doneIssues', { n: issues.moved }))
  if (!issues?.done) parts.push(t('hostMerge.donePending'))
  kb.status = { tone: 'info', text: parts.join(' ') }
  // What did not work stays until the person closes it: the core says it in English, as in its log.
  if (done.problems.length) notify({ key: `host-merged-${done.absorbed.host_id}`, tone: 'warning', icon: 'alert', title: t('hostMerge.problems', { absorb: absorbed }), items: done.problems.map((code) => ({ code })), testid: 'toast-host-merge-problems' })
}

async function hostDeleted(r: HostDeleted, name: string): Promise<void> {
  closeKbDialog()
  // The deletion stands also when something of the host could not be removed after it: then the notification stays.
  const left = r.problems.length > 0 || r.issues_failed > 0
  notify({
    key: `host-deleted-${r.host}`,
    tone: left ? 'warning' : 'info',
    icon: left ? 'alert' : 'check',
    title: t('kb.hostDelete.done', { name }),
    text: left ? t('kb.hostDelete.left') : undefined,
    timeout: left ? undefined : 12000,
    testid: 'toast-host-deleted',
  })
  await toList()
}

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
      icon: last.target.kind === 'system' ? 'layers' : last.other ? targetIcon(last.other) : 'server',
      title: n === 1 ? t('registry.added.toastOne', { name: last.name }) : t('registry.added.toastMany', { n, name: last.name }),
      text: t(last.other ? 'registry.added.toastLinked' : 'registry.added.toastText', { agent: last.agent }),
      timeout: 15000,
      testid: 'toast-agent-added',
      action: { label: t('registry.placed.show'), run: () => showInKb(last.target), testid: 'toast-agent-added-show' },
    })
  },
  { immediate: true },
)

/** An agent's reason in a notification: its start; the page that "Show" opens has all of it. */
const REASON = 160
const reason = (how: string) => {
  const chars = [...plain(how)]
  return chars.length > REASON ? `${chars.slice(0, REASON).join('').trimEnd()}…` : chars.join('')
}
/** An agent merged records: also said while this view is open, because one of its rows went away by itself. */
watch(
  () => registry.merged.length,
  (all, before) => {
    if (all <= (before ?? 0)) return all ? undefined : withdraw('agent-merged')
    const last = registry.merged[all - 1]!.view
    const n = Math.max(all - (before ?? 0), registry.merged.filter((m) => !m.seen).length)
    notify({
      key: 'agent-merged',
      tone: 'info',
      icon: 'merge',
      title: plain(n === 1 ? t('hostMerge.toastOne', mergedNames(last)) : t('hostMerge.toastMany', { n, ...mergedNames(last) })),
      text: last.how ? t('hostMerge.toastWhy', { how: reason(last.how) }) : undefined,
      from: mergedBy(last) || undefined,
      timeout: 15000,
      testid: 'toast-agent-merged',
      // Nothing to open when the kept host is what the person is looking at.
      action: kb.open && selHost.value?.host_id === last.kept.host_id ? undefined : { label: t('registry.placed.show'), run: () => showInKb({ kind: 'host', id: last.kept.host_id }), testid: 'toast-agent-merged-show' },
    })
  },
  { immediate: true },
)

/** The shown host became another one without the person's doing here. An agent's merge is written on the page anyway. */
watch(
  () => registry.followed,
  (m) => {
    if (!m || m.by === 'agent' || kbDialogs.open?.kind === 'host-merge') return
    kb.status = { tone: 'info', text: t('hostMerge.followed', { absorb: plain(mergedNames(m).absorb) }) }
  },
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
        <template v-if="kb.loaded && !kb.problem && !nothing">
          <button v-if="scope.available" type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="kb-workspaces" @click="ui.workspacesOpen = true"><Icon :name="hasWorkspaces() ? 'workspace' : 'plus'" />{{ t(hasWorkspaces() ? 'workspaces.title' : 'workspaces.manage.add') }}</button>
          <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="kb-system-add" @click="openKbDialog({ kind: 'system-form', system: null })"><Icon name="plus" />{{ t('kb.add.system') }}</button>
          <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="kb-host-add" @click="openKbDialog({ kind: 'host-form', host: null, systemId: null })"><Icon name="plus" />{{ t('kb.add.host') }}</button>
        </template>
      </div>
    </header>
    <!-- The view shows the active core's systems: it names that core when things name their core (cores.ts). -->
    <p v-if="coreTag(t, app.state?.active_core)" class="panel-core" data-testid="kb-core" :data-core="app.state?.active_core">
      <Icon name="server" /><span>{{ t('cores.tag.line', { core: coreTag(t, app.state?.active_core) }) }}</span>
    </p>
    <div v-if="kb.problem" class="message kb-failed" data-tone="danger">
      <Icon name="alert" /><span role="alert" data-testid="kb-problem">{{ kbErrorText(t, te, kb.problem) }}</span>
      <button type="button" class="btn btn-sm" data-testid="kb-retry" :aria-disabled="kb.loading" @click="readAgain()"><Icon name="refresh" />{{ kb.loading ? t('cores.failed.retrying') : t('cores.failed.retry') }}</button>
    </div>
    <p v-else-if="kb.overviewProblem" class="message" data-tone="warning" data-testid="kb-overview-problem">
      <Icon name="alert" /><span>{{ t('kb.overviewProblem', { reason: kbErrorText(t, te, kb.overviewProblem) }) }}</span>
    </p>

    <LoadingState v-if="!kb.loaded" class="kb-loading" :label="t('common.loading')" :text="t('common.loading')" />
    <EmptyState v-else-if="nothing" icon="layers" testid="kb-none">
      {{ t('kb.none.title') }}
      <template #hint>{{ t('kb.none.hint') }}</template>
      <template #action>
        <button type="button" class="btn btn-primary" aria-haspopup="dialog" data-testid="kb-host-add" @click="openKbDialog({ kind: 'host-form', host: null, systemId: null })"><Icon name="plus" />{{ t('kb.add.host') }}</button>
        <button type="button" class="btn" aria-haspopup="dialog" data-testid="kb-system-add" @click="openKbDialog({ kind: 'system-form', system: null })"><Icon name="plus" />{{ t('kb.add.system') }}</button>
        <button v-if="linkable()" type="button" class="btn" aria-haspopup="dialog" data-testid="kb-target-link" @click="openKbDialog({ kind: 'target-link', system: null, context: null })"><Icon name="plus" />{{ t('targets.link.open') }}</button>
        <button v-if="scope.available" type="button" class="btn" aria-haspopup="dialog" data-testid="kb-workspaces" @click="ui.workspacesOpen = true"><Icon :name="hasWorkspaces() ? 'workspace' : 'plus'" />{{ t(hasWorkspaces() ? 'workspaces.title' : 'workspaces.manage.add') }}</button>
      </template>
    </EmptyState>

    <div v-else-if="!kb.problem" class="kb-layout">
      <KbList ref="list" @show="show" />

      <!-- The page of the item that is shown. -->
      <section v-if="sel && (selSystem || selRow)" ref="detail" class="kb-detail" aria-labelledby="kb-detail-title" data-testid="kb-detail" :data-kind="selOther ? selOther.kind : sel.kind" :data-id="sel.id">
        <button type="button" class="btn btn-sm btn-quiet kb-back" data-testid="kb-back" @click="backToList()">
          <Icon name="chevronLeft" />{{ t('kb.detail.back') }}
        </button>
        <header class="kb-detail-head">
          <h3 id="kb-detail-title" ref="detailHeading" tabindex="-1" data-testid="kb-detail-title">
            <Icon :name="selSystem ? 'layers' : selOther ? targetIcon(selOther.kind) : 'server'" /><span>{{ selName }}</span>
            <StatusBadge v-if="selTarget?.counts_as_production" data-testid="kb-production">{{ t('targets.production.badge') }}</StatusBadge>
            <StatusBadge v-if="selSystem?.deleted_on_server" :tone="selSystem.deleted_on_server.kept ? undefined : 'warning'" data-testid="kb-system-gone-badge">{{ t(selSystem.deleted_on_server.kept ? 'kb.gone.keptBadge' : 'kb.gone.badge') }}</StatusBadge>
            <StatusBadge v-if="selHost?.connected === false" tone="warning" data-testid="kb-not-connected">{{ t('registry.added.notConnected') }}</StatusBadge>
          </h3>
          <!-- Where it is: the address and the systems of a host; the prefix and the system groups of a system. -->
          <div class="kb-ident" data-testid="kb-ident">
            <template v-if="selSystem">
              <span><span class="muted">{{ t('registry.system.prefix') }}</span> <code>{{ selSystem.prefix }}</code></span>
              <div v-if="selSystem.areas.length" class="entry-tags"><span class="muted">{{ t(selSystem.areas.length > 1 ? 'registry.system.areas' : 'registry.system.area') }}</span> <TagList :values="selSystem.areas" :label="t(selSystem.areas.length > 1 ? 'registry.system.areas' : 'registry.system.area')" testid="kb-system-areas" /></div>
            </template>
            <template v-else-if="selHost">
              <code v-if="hostAddress(selHost)" class="kb-address" data-testid="kb-address">{{ hostAddress(selHost) }}</code>
              <span v-if="selHost.given_name && selHost.machine_name && selHost.given_name !== selHost.machine_name" class="muted">{{ t('kb.host.reports', { name: selHost.machine_name }) }}</span>
            </template>
            <template v-else-if="selOther">
              <span data-testid="kb-target-kind" :data-provider="selTarget?.provider ?? undefined">{{ selTarget ? kindText(t, selTarget.kind, selTarget.provider) : t(selOther.kind === 'cluster' ? 'targets.kind.cluster' : 'targets.kind.account') }}</span>
              <code v-for="a in selTarget?.addresses ?? (selOther.address ? [selOther.address] : [])" :key="a" class="kb-address">{{ a }}</code>
              <span v-if="selTarget?.account">
                <span class="muted">{{ t('targets.ident.account') }}</span> <button v-if="hostRow(selTarget.account.record)" type="button" class="btn-link" data-testid="target-account" @click="follow({ kind: 'host', id: selTarget.account.record })">{{ selTarget.account.account }}</button><code v-else>{{ selTarget.account.account }}</code>
                <span class="muted">{{ ' ' }}{{ t('targets.way.region', { region: selTarget.account.region }) }}</span>
              </span>
            </template>
            <template v-if="selWorkspaces.length">
              <span data-testid="kb-workspace"><span class="muted">{{ t('workspaces.one') }}</span> {{ selWorkspaces.map(workspacePath).join(', ') }}<template v-if="selRow && hostSystems.length">{{ ' ' }}<span class="muted">{{ t('workspaces.fromSystems') }}</span></template></span>
            </template>
            <template v-if="selHost">
              <span v-if="hostSystems.length" class="kb-ident-systems">
                <span class="muted">{{ t('kb.detail.in') }}</span>
                <span v-for="p in hostSystems" :key="p.id"><button type="button" class="btn-link" data-testid="kb-host-system-link" :data-system="p.id" @click="follow({ kind: 'system', id: p.id })">{{ systemWords(t, p) }}</button></span>
              </span>
            </template>
          </div>
          <p v-if="addedText" class="muted kb-added" data-testid="kb-added" :data-connected="selHost ? selHost.connected !== false : undefined">{{ addedText }}</p>
          <p v-for="m in mergedHere" :key="m.absorbed.host_id" class="muted kb-added" data-testid="kb-merged-by-agent" :data-id="m.absorbed.host_id"><PlainText :text="t('hostMerge.byAgent', { agent: mergedBy(m), absorb: mergedNames(m).absorb, how: m.how ?? '' })" /></p>
          <div class="actions">
            <button
              v-if="selHost"
              v-tip="withKeys(t('connect.action.connectHost'), 'connect')"
              type="button"
              class="btn btn-primary"
              aria-haspopup="dialog"
              aria-keyshortcuts="Control+Shift+O"
              data-testid="kb-connect"
              @click="openConnect(selHost.host_id)"
            >
              <Icon name="plug" />{{ t('connect.action.connectHost') }}
            </button>
            <RowMenu v-if="actions.length" :key="sel.id" :of="selName" :actions="actions" testid="kb-item-menu" />
          </div>
        </header>
        <p v-if="selOutside" class="message" data-tone="info" data-testid="kb-outside"><Icon name="info" /><span>{{ t('workspaces.outsidePage') }}</span></p>
        <p v-if="kb.status" class="message" :data-tone="kb.status.tone" role="status" data-testid="kb-status"><Icon :name="kb.status.tone === 'danger' ? 'alert' : 'check'" /><span>{{ kb.status.text }}</span></p>
        <!-- The server no longer has the system: what that means for the copy here, and, until the person has decided, what they
             can do with it (owner's decision of job-4j54: nothing is removed without them). Keeping changes nothing that is
             here, so it is one press; removing asks for the name (SystemDeleteConfirm.vue). -->
        <p v-if="selSystem?.deleted_on_server?.kept" class="message" data-tone="info" data-testid="kb-gone" data-kept="true"><Icon name="info" /><span>{{ t('kb.gone.keptText', { date: when(selSystem.deleted_on_server.deleted_at) }) }}</span></p>
        <section v-else-if="selSystem?.deleted_on_server" class="message" data-tone="warning" aria-labelledby="kb-gone-title" data-testid="kb-gone" data-kept="false">
          <Icon name="alert" />
          <div class="stack">
            <p><strong id="kb-gone-title">{{ t('kb.gone.title', { date: when(selSystem.deleted_on_server.deleted_at) }) }}</strong> {{ t('kb.gone.text') }}</p>
            <span class="actions">
              <button type="button" class="btn btn-sm" :aria-disabled="keeping || undefined" data-testid="kb-gone-keep" @click="keepLocal(selSystem)">{{ t('kb.gone.keep') }}</button>
              <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="kb-gone-remove" @click="openKbDialog({ kind: 'system-delete', system: selSystem })"><Icon name="trash" />{{ t('kb.delete.copyOpen') }}</button>
            </span>
          </div>
        </section>
        <div v-if="selHost && !hostSystems.length" class="message" data-tone="info" data-testid="kb-no-system">
          <Icon name="info" /><span>{{ t('kb.detail.noSystem') }}</span>
          <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="kb-choose-system" @click="openHostDialog(selHost)">{{ t('kb.detail.choose') }}</button>
        </div>
        <template v-if="selOther">
          <p v-if="!selTarget && targets.problem" class="message" data-tone="danger" role="alert" data-testid="target-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, targets.problem) }}</span></p>
          <LoadingState v-else-if="!selTarget && targets.loading" :label="t('common.loading')" />
        </template>
        <div v-if="selTarget?.production === 'suggested'" class="message" data-tone="info" data-testid="target-production-suggested">
          <Icon name="question" />
          <div class="stack">
            <p>{{ t('targets.production.suggested') }}</p>
            <span class="actions">
              <button type="button" class="btn btn-sm" data-testid="target-production-confirm" @click="production(selTarget, true)">{{ t('targets.production.confirm') }}</button>
              <button type="button" class="btn btn-sm" data-testid="target-production-deny" @click="production(selTarget, false)">{{ t('targets.production.deny') }}</button>
            </span>
          </div>
        </div>
        <p v-if="selTarget && !selTarget.identity_confirmed" class="message" data-tone="info" data-testid="target-unconfirmed"><Icon name="info" /><span>{{ t('targets.ident.unconfirmed') }}</span></p>
        <!-- Copies of one machine: in words, each other host a way to it (ui-components/tooltip keeps what a person needs in
             order to act out of a hint). -->
        <div v-if="selHost && selClones.length" class="message kb-clones" data-tone="warning" data-testid="kb-clones" :data-count="selHost.duplicate_of.length">
          <Icon name="copy" />
          <div class="stack">
            <p v-for="g in selClones" :key="g.clause" :data-clause="g.clause">
              <i18n-t :keypath="`kb.clones.${g.clause}`" tag="span" scope="global">
                <template #hosts>
                  <template v-for="(p, i) in cloneNames(g)" :key="i">
                    <button v-if="p.type === 'element' && hostRow(g.hosts[p.index]!.id)" type="button" class="btn-link" data-testid="kb-clone-link" :data-id="g.hosts[p.index]!.id" @click="follow({ kind: 'host', id: g.hosts[p.index]!.id })">{{ p.value }}</button>
                    <template v-else>{{ p.value }}</template>
                  </template>
                </template>
              </i18n-t>
            </p>
            <p class="field-hint">{{ t('kb.clones.hint') }}</p>
          </div>
        </div>

        <template v-if="selHost">
          <HostQuestion v-for="q in hostQuestionsAbout(selHost.host_id)" :key="hostQuestionKey(q)" :q="q" place="page" :leads="hostQuestionKey(q) === leading" @below="(is) => (is ? questionsBelow.add(hostQuestionKey(q)) : questionsBelow.delete(hostQuestionKey(q)))" />
        </template>
        <WaitingAddresses v-if="selHost" :key="`a${selHost.host_id}`" :host="selHost" :addresses="selHost.waiting_addresses ?? []" @done="detailHeading?.focus()" />
        <AccessList v-if="selHost" :key="selHost.host_id" :host="selHost" />
        <template v-if="selTarget">
          <TargetWays :key="`w${selTarget.record_id}`" :target="selTarget" />
          <TargetWebPages v-if="selTarget.web_entries" :key="`e${selTarget.record_id}`" :target="selTarget" />
          <TargetPlacements :key="`p${selTarget.record_id}`" :target="selTarget" @shown="shown" />
        </template>
        <KbMembers v-if="selSystem" :system="selSystem" :hosts="selSystem.hosts.filter(isHost)" @shown="shown" />
        <KbTargets v-if="selSystem" :system="selSystem" :rows="selSystem.hosts.filter((h) => !isHost(h))" @shown="shown" />
        <OpenIssues v-if="selSystem || selHost" :key="`i${sel.id}`" :system="selSystem" :host="selHost" />
        <KbNotes />
        <TargetCollection v-if="selTarget" :key="`c${selTarget.record_id}`" :target="selTarget" />
        <KbDescription />
        <KbManage :system="selSystem" :host="selRow" @shown="shown" />
      </section>
      <div v-else class="kb-detail kb-detail-none">
        <EmptyState icon="layers" testid="kb-detail-none">{{ t('kb.detail.none') }}</EmptyState>
      </div>
    </div>
  </section>
  <!-- Out of the view's pane: another tab can come to the front while one of these is open (a tab docked from another window, a
       shortcut pressed there), and a modal dialog in a pane that is not on screen is not seen and still blocks the window. -->
  <Teleport to="body">
    <template v-for="d in kbDialogs.open ? [kbDialogs.open] : []" :key="kbDialogs.key">
      <SystemForm v-if="d.kind === 'system-form'" :system="d.system" @cancel="closeKbDialog()" @saved="systemSaved" @show="(id: string) => follow({ kind: 'system', id })" />
      <HostForm v-else-if="d.kind === 'host-form'" :host="d.host" :system-id="d.systemId" @cancel="closeKbDialog()" @saved="hostSaved" @show="(id: string) => follow({ kind: 'host', id })" />
      <SystemDeleteConfirm v-else-if="d.kind === 'system-delete'" :system="d.system" @cancel="closeKbDialog()" @deleted="systemDeleted" />
      <HostDelete v-else-if="d.kind === 'host-delete'" :host="d.host" @cancel="closeKbDialog()" @deleted="hostDeleted" />
      <HostAddressSplit v-else-if="d.kind === 'address-split'" :host="d.host" @cancel="closeKbDialog()" @split="addressSplit" />
      <HostMerge v-else-if="d.kind === 'host-merge'" :host="d.host" @cancel="closeKbDialog()" @merged="hostMerged" />
      <HostMove v-else-if="d.kind === 'host-move'" :hosts="d.hosts" :from="d.from" @cancel="closeKbDialog()" @moved="hostsMoved" @unfinished="reloadKb()" />
      <TargetLink v-else-if="d.kind === 'target-link'" :system="d.system" :context="d.context" @cancel="closeKbDialog()" @linked="targetLinked" @placed="(row, system) => targetPlaced(row, system, true)" />
      <TargetPlace v-else-if="d.kind === 'target-place'" :target="d.target" :placement="d.placement" @cancel="closeKbDialog()" @saved="targetPlaced" />
      <WorkspaceMove v-else-if="d.kind === 'workspace-move'" :system="d.system" :host="d.host" @cancel="closeKbDialog()" @moved="workspaceMoved" />
      <TargetDelete v-else-if="d.kind === 'target-delete'" :target="d.target" @cancel="closeKbDialog()" @deleted="targetDeleted" />
    </template>
  </Teleport>
</template>
