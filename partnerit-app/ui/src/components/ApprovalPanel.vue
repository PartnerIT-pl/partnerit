<script setup lang="ts">
// The approval panel: the commands held for the user's decision, with where they came from, the measured impact and
// the time left. Refuse is the default action and has the keyboard; only these two buttons decide. Both are plain
// buttons outside any form, so Enter on anything else never approves, and no shortcut or toast approves either. A new
// hold does not open the panel by itself; it is announced (TerminalWorkspace.vue).
// A hold from a web session names the session and the site, and shows a picture of the element the action is about
// (HoldPicture.vue). After the commands, which an agent waits for, come the person's own messages to agents that were not sent because
// of a possible secret (HoldMessage.vue): the same card and keyboard, an answer of their own (held-messages.ts). A command with a secret in it shows the original under the marked one (HoldSecret.vue); its impact is said to be unmeasurable on a web page instead of a count.
import { nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, type HoldView, type SecretQuestion } from '../api'
import { plain } from '../excerpt-lines'
import { closeSide, showView } from '../panels'
import { elsewhereTab, goTo } from '../tab-moves'
import { withKeys } from '../keyboard'
import { vCard, vMore } from '../scroll-ends'
import { decideHold, dropMessage, heldUntil, sameCall, services } from '../services'
import { coreTag, itemKey } from '../cores'
import { cloudParts, errorText, clusterOf, noteText, originParts, outcomeText } from '../text'
import { agentTab, askerWords } from '../person-text'
import { lookedAt } from '../ssh-questions'
import { activate, type Tab } from '../workspace'
import { answerMessage, messageKey } from '../held-messages'
import { callTitle } from '../call-titles'
import HoldMenu from './HoldMenu.vue'
import HoldMessage from './HoldMessage.vue'
import HoldPicture from './HoldPicture.vue'
import HoldSecret from './HoldSecret.vue'
import ApproveButton from './ui/ApproveButton.vue'
import EmptyState from './ui/EmptyState.vue'
import Icon from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'
import SidePanel from './ui/SidePanel.vue'
import StatusBadge from './ui/StatusBadge.vue'
import TimeLeft from './ui/TimeLeft.vue'

const { t, te } = useI18n()
const problem = ref<string | null>(null)
// It stands at the top of the panel; after a long entry the button that was pressed is far below it.
watch(problem, (p) => p && void nextTick(() => document.querySelector('[data-testid=approvals-panel]')?.scrollTo({ top: 0 })))

/** How long a decision that came too late waits for the core's word on how the hold ended. */
const ENDED_WAIT_MS = 500

// The first hold's Refuse button takes the keyboard when the panel opens. When the list changes while the panel is
// open, the keyboard moves to it only from inside the panel or from nowhere (the hold that had it was decided): a new
// hold never takes the keyboard out of a terminal the user is typing in; it is announced instead. With no hold left
// and the panel still open (the list emptied by itself, below), the keyboard goes to the panel's heading rather than
// being lost.
// The keyboard stays on a hold that is still there. The question that had it can be replaced by a new one of the same call: the
// new one is shown in its place with the keyboard on Refuse, wherever it was on the old one, never on Approve.
const holdAt = (e: Element | null) => {
  const card = e?.closest<HTMLElement>('.hold')
  if (!card) return null
  return card.dataset.testid === 'hold-message' ? card.dataset.id! : itemKey(card.dataset.core, card.dataset.id!)
}
/** The keys of everything in the panel, in its order. */
const keys = () => [...services.holds.map((h) => itemKey(h.view.core, h.view.id)), ...services.messages.map(messageKey)]
/** What stands in the panel, by key: read when it changes, to know the hold that has gone. */
let stood = new Map<string, HoldView>()
/** The conversation of each message there: a newer blocked message takes the place of an older one with the same value. */
let stoodMessages = new Map<string, string>()
watch(
  () => [services.panelOpen, keys().join(',')] as const,
  async ([open], before) => {
    if (!open) return
    const opened = !before?.[0]
    const had = holdAt(document.activeElement)
    const old = had ? stood.get(had) : undefined
    const oldMessage = had ? stoodMessages.get(had) : undefined
    stood = new Map(services.holds.map((h) => [itemKey(h.view.core, h.view.id), h.view]))
    stoodMessages = new Map(services.messages.map((q) => [messageKey(q), itemKey(q.core, q.conversation)]))
    await nextTick()
    const panel = document.querySelector<HTMLElement>('[data-testid=approvals-panel]')
    // Closed meanwhile by the person's decision on the last hold: the keyboard goes back where it came from instead.
    if (!panel || !services.panelOpen) return
    const active = document.activeElement
    if (!opened && active && active !== document.body && !panel.contains(active)) return
    if (!opened && had && holdAt(active) === had) return
    const heir = old && services.holds.find((h) => sameCall(h.view, old))
    const heirMessage = oldMessage ? [...services.messages].reverse().find((q) => itemKey(q.core, q.conversation) === oldMessage) : undefined
    const heirKey = heir ? itemKey(heir.view.core, heir.view.id) : heirMessage ? messageKey(heirMessage) : null
    const cards = [...panel.querySelectorAll<HTMLElement>('.hold')]
    const card = cards.find((c) => heirKey && holdAt(c) === heirKey) ?? cards[0]
    const cancel = card?.querySelector<HTMLButtonElement>('[data-testid=hold-cancel], [data-testid=hold-message-cancel]')
    if (!cancel) {
      if (!opened) panel.querySelector<HTMLElement>('h2')?.focus()
      return
    }
    // The buttons of a hold stay in view by themselves (sticky), so the focus does not scroll the panel: the first
    // hold (or the one that took the place of another) is shown from its top, where the command is.
    cancel.focus({ preventScroll: true })
    panel.scrollTop = 0
    // In a short panel the heading scrolls with the list (views.css), and the hold starts at the panel's edge.
    const head = panel.querySelector('.panel-head')
    const docked = head && getComputedStyle(head).position !== 'static' ? head.getBoundingClientRect().height : 0
    if (card !== cards[0] || (head && !docked)) panel.scrollTop = card.getBoundingClientRect().top - panel.getBoundingClientRect().top - docked
    // Unless the panel is too low for that (800 x 600 at 200 % text, above a notification): a focused button is whole.
    // Measured two frames later: the notification of this very hold leaves as the panel opens, and its room with it.
    requestAnimationFrame(() =>
      requestAnimationFrame(() => {
        if (document.activeElement === cancel && cancel.getBoundingClientRect().bottom > panel.getBoundingClientRect().bottom) cancel.scrollIntoView({ block: 'nearest' })
      }),
    )
  },
  { immediate: true },
)

// The person's own decision on the last held command closes the panel: nothing is left in it to decide, and the
// keyboard goes back to where it was before the panel opened (SidePanel.vue, focus-return.ts). A list emptied by
// anything else (the agent withdrew the command, its time ran out, another window decided) leaves the panel open on
// its empty state: the person did not ask for the change, and a panel that vanished by itself would hide what
// happened; the notification of the hold's end says it (held-ends.ts). A decision that failed keeps the panel open
// on its error.
const mine = new Set<string>()
watch(
  keys,
  (now, before) => {
    const gone = (before ?? []).filter((k) => !now.includes(k))
    const decidedHere = gone.some((k) => mine.has(k))
    for (const k of gone) mine.delete(k)
    if (services.panelOpen && !now.length && decidedHere && !problem.value) closeSide()
  },
)

type HoldNote = HoldView['sections'][number]['notes'][number]
/** The clusters and accounts the command acts on, each once: where it lands, so it stands with the place, above the command. */
function clusters(h: HoldView): ReturnType<typeof clusterOf>[] {
  const seen = new Map<string, ReturnType<typeof clusterOf>>()
  for (const n of h.sections.flatMap((s) => s.notes)) {
    if (n.kind !== 'cloud_cluster') continue
    const c = clusterOf(t, n)
    seen.set(`${c.what} ${c.doubt}`, c)
  }
  return [...seen.values()]
}
/** What the outcome of a menu's entry says already: that nothing was measured. */
const SAID_BY_MENU = new Set(['typed_without_guard', 'console_unmeasured'])
/** Nothing beside the entry was found: its words above are what counts, and this line only says that nothing was measured. */
const onlyMenu = (h: HoldView, s: HoldView['sections'][number]) => Boolean(h.menu) && Array.isArray(s.outcome.labels) && s.outcome.labels.every((l) => l === h.menu?.says)
/** A command of one part has its cluster above; of several, each part also says which is its own. */
const notesOf = (h: HoldView, notes: HoldNote[]) => notes.filter((n) => !(h.menu && SAID_BY_MENU.has(n.kind)) && (h.sections.length > 1 || n.kind !== 'cloud_cluster'))

/** What Approve of this hold stands for, and where: the holds before it, the command and whether its impact is known yet. */
const approves = (i: number, h: HoldView) => `${services.holds.slice(0, i).map((x) => itemKey(x.view.core, x.view.id)).join()} ${h.command} ${h.menu?.says ?? ''} ${h.measuring}`

/** Longer than two lines at 200 % text in the smallest window: such a summary does not stay over the buttons there. */
const LONG_SUMMARY = 100

const isWeb = (h: HoldView) => h.origin.kind === 'web'
/** An id for the hold's elements: hold ids are each core's own. */
const domId = (h: HoldView) => `hold-${(h.core ?? '').replace(/[^A-Za-z0-9_-]/g, '_')}-${h.id}`

/** The element a held web action is about: the label the gate measured, for the picture's text alternative. */
function elementLabel(h: HoldView): string {
  for (const s of h.sections) {
    const labels = s.outcome.labels
    if (Array.isArray(labels) && labels.length) return String(labels[0])
    const note = s.notes.find((n) => n.kind === 'gui_label')
    if (note?.label) return String(note.label)
  }
  return ''
}

/** The impact in one line: the first measured part, then how much it affects and how many more parts there are. The two are apart
 *  because a short panel may cut the first (views.css), never the second. */
function summaryParts(h: HoldView): { what: string; rest: string } {
  if (h.measuring) return { what: t('approvals.measuring'), rest: '' }
  const [first, ...others] = h.sections
  if (!first) return { what: h.forced ? t('approvals.forced') : '', rest: '' }
  const more = others.length ? t('approvals.more', { n: others.length }) : ''
  // The other risks of a menu's entry are read above, before Approve works: here they would push the entry's words out of a short panel.
  if (h.menu) return { what: t('approvals.menu.summary'), rest: '' }
  const cloud = cloudParts(t, first)
  if (cloud?.count) return { what: `${cloud.effect}.`, rest: [cloud.count, more].filter(Boolean).join(' ') }
  return { what: outcomeText(t, first, isWeb(h), h.menu), rest: more }
}
const summary = (h: HoldView): string => Object.values(summaryParts(h)).filter(Boolean).join(' ')

const ORIGIN_ICON = { rdp: 'monitor', vnc: 'monitor', web: 'globe', ssh: 'sessions', console: 'terminal', local: 'terminal', other: 'terminal' } as const

async function decide(id: string, decision: 'approve' | 'cancel', core?: string): Promise<void> {
  problem.value = null
  const key = itemKey(core, id)
  mine.add(key)
  try {
    await decideHold(id, decision, core)
  } catch (e) {
    mine.delete(key)
    const error = asApiError(e)
    // Too late: the notification of the hold's end says it, with the command (held-ends.ts); said here only if the core
    // does not tell how the hold ended.
    if (error.code === 'approval_ended') {
      await new Promise((r) => window.setTimeout(r, ENDED_WAIT_MS))
      if (services.endedHolds.some((h) => h.id === id && h.core === core)) return
    }
    problem.value = errorText(t, te, error)
  }
}

/** The answer about a message that was not sent: never a decision on a command. */
async function answer(q: SecretQuestion, choice: 'allow' | 'keep_blocked'): Promise<void> {
  problem.value = null
  const key = messageKey(q)
  mine.add(key)
  try {
    await answerMessage(t, q, choice)
  } catch (e) {
    mine.delete(key)
    const error = asApiError(e)
    problem.value = error.code === 'prompt_not_found' ? t('approvals.message.gone') : errorText(t, te, error)
    if (error.code === 'prompt_not_found') dropMessage(q.core, q.id)
  }
}

/** The tab of the agent that asks, when it is open and not the one on screen: the way to it. */
function tabToShow(h: HoldView): Tab | undefined {
  const tab = agentTab(h.asker, h.core)
  return tab && !lookedAt(tab) ? tab : undefined
}

/** The same when the agent's tab is in another window. */
const elsewhereOf = (h: HoldView) => (h.asker?.terminal ? elsewhereTab(h.core, { terminal: h.asker.terminal }) : undefined)

/** Shows the agent's tab beside the panel, which stays: the decision still waits in it. */
function showTab(tab: Tab): void {
  showView(null)
  activate(tab.key)
  requestAnimationFrame(() => tab.session.focus())
}
</script>

<template>
  <SidePanel
    id="approvals-panel"
    :open="services.panelOpen"
    :title="t('approvals.title')"
    testid="approvals-panel"
    close-testid="approvals-close"
    :close-label="t('approvals.close')"
    :close-tip="withKeys(t('approvals.close'), 'approvals')"
    :focus-on-open="services.holds.length + services.messages.length === 0"
    @close="closeSide()"
  >
    <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="approvals-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
    <EmptyState v-if="!services.holds.length && !services.messages.length" icon="shieldCheck" testid="approvals-none">{{ t('approvals.none') }}</EmptyState>
    <article
      v-for="(h, i) in services.holds"
      v-card
      :key="itemKey(h.view.core, h.view.id)"
      class="entry hold"
      :class="{ 'hold-on-cluster': clusters(h.view).length > 0 }"
      data-testid="hold"
      :data-id="h.view.id"
      :data-core="h.view.core"
      :aria-labelledby="h.view.menu ? `${domId(h.view)}-what ${domId(h.view)}-words` : `${domId(h.view)}-what`"
    >
      <div class="entry-line">
        <StatusBadge tone="warning" icon="shield" class="hold-mark">{{ t('approvals.held') }}</StatusBadge>
        <TimeLeft :until="heldUntil(h)" label="approvals.timeLeft" :note="h === services.holds[0]" testid="hold-time" />
      </div>
      <!-- Who asks and where it runs, then the command: together they say what is about to happen, so they come first
           and are in view when the panel opens, also at 800 x 600 and 200 % text. -->
      <div class="hold-where hold-agent-line">
        <Icon name="agent" />
        <span class="hold-agent" data-testid="hold-agent"><PlainText :text="h.view.asker ? askerWords(t, h.view.asker, h.view.core) : t('approvals.agentUnknown')" /></span>
        <button v-if="tabToShow(h.view)" type="button" class="btn btn-sm" data-testid="hold-agent-show" @click="showTab(tabToShow(h.view)!)">{{ t('prompt.toast.showTab') }}</button>
        <button v-else-if="elsewhereOf(h.view)" type="button" class="btn btn-sm" data-testid="hold-agent-window" @click="goTo(elsewhereOf(h.view)!)">{{ t('tabWindow.showWindow') }}</button>
      </div>
      <p class="hold-where hold-from">
        <Icon :name="ORIGIN_ICON[h.view.origin.kind]" />
        <span class="hold-origin" data-testid="hold-origin">
          <span>{{ originParts(t, h.view.origin).label }}</span>{{ ' ' }}<code v-if="originParts(t, h.view.origin).detail"><PlainText :text="originParts(t, h.view.origin).detail" /></code>
        </span>
      </p>
      <!-- The cluster or the cloud account it acts on (job-iwj4.5): the name, its systems, production and any doubt about the
           name, in full strength: approving on the wrong cluster is the mistake this panel is for. -->
      <div v-for="(c, j) in clusters(h.view)" :key="`c${j}`" class="hold-cluster" data-testid="hold-cluster" :data-known="c.known" :data-production="c.production || undefined">
        <p class="hold-where">
          <Icon :name="c.account ? 'cloud' : 'cluster'" />
          <span class="hold-cluster-name"><StatusBadge v-if="c.production" tone="warning" icon="alert" data-testid="hold-production">{{ t('targets.production.badge') }}</StatusBadge> <PlainText :text="c.what" /></span>
        </p>
        <p v-if="c.doubt || !c.known" class="hold-doubt" data-testid="hold-cluster-doubt"><Icon name="alert" /><span><PlainText :text="c.doubt || t('approvals.cluster.unknownDo')" /></span></p>
      </div>
      <!-- The core that holds the command, when holds name their core (cores.ts `coreTag`): the decision goes there. -->
      <p v-if="coreTag(t, h.view.core)" class="hold-where" data-testid="hold-core" :data-core="h.view.core">
        <Icon name="server" /><span>{{ t('cores.tag.line', { core: coreTag(t, h.view.core) }) }}</span>
      </p>
      <HoldMenu v-if="h.view.menu" :menu="h.view.menu" :command="h.view.command" :id-base="domId(h.view)" />
      <template v-else>
        <p class="hold-label hold-what" :id="`${domId(h.view)}-what`">{{ t('approvals.what') }}</p>
        <pre v-more class="command" data-testid="hold-command" tabindex="0"><PlainText :text="h.view.command" lines /></pre>
      </template>
      <HoldSecret v-if="h.view.incident" :incident="h.view.incident" :core="h.view.core" />
      <template v-if="isWeb(h.view)">
        <p class="hold-label">{{ t('approvals.element') }}</p>
        <HoldPicture :id="h.view.id" :core="h.view.core" :label="plain(elementLabel(h.view))" />
      </template>
      <p class="hold-label">{{ t('approvals.impact') }}</p>
      <p v-if="h.view.forced" class="muted">{{ t('approvals.forced') }}</p>
      <p v-if="h.view.measuring" class="muted" data-testid="hold-measuring">{{ t('approvals.measuring') }}</p>
      <section v-for="(s, j) in h.view.sections" :key="j" class="hold-section">
        <!-- The part of the command a section measures is named only when the command has several parts. -->
        <p v-if="h.view.sections.length > 1 || s.title.trim() !== h.view.command.trim()" class="hold-title" data-testid="hold-title"><PlainText :text="callTitle(t, s.title)" /><span v-if="s.server" class="muted"> · <PlainText :text="t('approvals.server', { server: s.server })" /></span></p>
        <p class="hold-outcome" data-testid="hold-outcome" :data-quiet="onlyMenu(h.view, s) || undefined" :data-kind="s.outcome.kind"><PlainText :text="outcomeText(t, s, isWeb(h.view), h.view.menu)" /></p>
        <ul v-if="s.items.length" class="hold-items">
          <li v-for="item in s.items" :key="item" class="mono"><PlainText :text="item" /></li>
          <li v-if="s.more" class="muted">{{ t('approvals.more', { n: s.more }) }}</li>
        </ul>
        <p v-for="(n, k) in notesOf(h.view, s.notes)" :key="k" class="muted" data-testid="hold-note"><PlainText :text="noteText(t, n, isWeb(h.view))" /></p>
      </section>
      <!-- In a short panel the impact is below the fold while these buttons are not: its line then stands above them
           too (views.css), so nobody approves without seeing it. The whole of it is read above, once. -->
      <div class="hold-decision" :data-long="summary(h.view).length > LONG_SUMMARY">
      <p class="hold-summary" aria-hidden="true" data-testid="hold-summary"><span class="hold-summary-what"><PlainText :text="summaryParts(h.view).what" /></span><template v-if="summaryParts(h.view).rest">{{ ' ' }}<span><PlainText :text="summaryParts(h.view).rest" /></span></template></p>
      <div class="actions hold-actions">
        <button type="button" class="btn" data-testid="hold-cancel" @click="decide(h.view.id, 'cancel', h.view.core)">
          <Icon name="x" />{{ t('approvals.cancel') }}
        </button>
        <ApproveButton class="btn btn-danger" :after="approves(i, h.view)" data-testid="hold-approve" @approve="decide(h.view.id, 'approve', h.view.core)">
          <Icon name="check" />{{ t('approvals.approve') }}
        </ApproveButton>
      </div>
      </div>
    </article>
    <HoldMessage v-for="(q, i) in services.messages" :key="messageKey(q)" :q="q" :after="keys().slice(0, services.holds.length + i).join()" @answer="(choice) => answer(q, choice)" />
  </SidePanel>
</template>
