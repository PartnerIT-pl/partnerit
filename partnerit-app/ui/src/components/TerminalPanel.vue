<script setup lang="ts">
import { computed, nextTick, onMounted, ref, watch, watchEffect } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError } from '../api'
import { cliAdvice } from '../agent-clis'
import { refusalTexts, warningParts } from '../launch-texts.ts'
import { agentOf, endedOf, sessionOf } from '../services'
import CoreElsewhere from './CoreElsewhere.vue'
import { agentEndText, closeText, errorText, notGuardedWhy } from '../text'
import { keysBack, withKeys } from '../keyboard'
import { vMore } from '../scroll-ends'
import { closeTab, elsewhere, setTerminalControl, terminalKind, type Tab } from '../workspace'
import CodeText from './ui/CodeText.vue'
import PlainText from './ui/PlainText.vue'
import Icon from './ui/Icon.vue'
import LinkState from './LinkState.vue'
import LoadingState from './ui/LoadingState.vue'
import PathText from './ui/PathText.vue'
import TabQuestion from './TabQuestion.vue'
import { mayTakeKeyboard } from '../pane-keyboard'
import { onTerminalContext } from '../webview-defaults'
import { calmOn, questionOn } from '../question-turn'
import { itemKey } from '../cores'
import { cancelAttempt, isRunning, phaseOf } from '../connect-attempt'
import { startHold } from '../keyboard-hold'
import { delegated, personRow, personTypes, questionFor } from '../person-sessions'
import ConnectQuestion from './ConnectQuestion.vue'
import HandoverQuestion from './HandoverQuestion.vue'
import { connectAskOf, connectKey } from '../workspace-questions'
import { workspaceOf } from '../workspace-text'
import PersonBar from './PersonBar.vue'
import ConsoleTools from './ConsoleTools.vue'
import TerminalSearch from './TerminalSearch.vue'

/** `shown`: on screen, alone or beside another tab; `active`: the tab that is worked in. */
const props = defineProps<{ tab: Tab; shown: boolean; active: boolean }>()
const { t, te } = useI18n()
const host = ref<HTMLElement | null>(null)
const panel = ref<HTMLElement | null>(null)
const session = props.tab.session

// The launch of an agent tab; read again when the session's state changes (its terminal id is set before it runs).
const agent = computed(() => (props.tab.agent && session.state.status !== 'starting' ? agentOf(session.id, session.core) : undefined))
// An agent's tab or a session's view on a core that is not the active one: its guard or its session's control is
// told by that core's lists, so the bar says where the tab's core is instead. A plain terminal needs no bar.
const away = computed(() => Boolean(props.tab.agent || props.tab.view) && elsewhere(session.core))
const missing = computed(() => {
  const a = agent.value
  if (!a) return ''
  return notGuardedWhy(t, a)
})
// An interactive Copilot CLI launch before the user's first prompt (job-ir5): the guard cannot be known yet, so the bar
// says what the agent waits for instead of "checking". Not an alarm: the neutral tone stays.
const waiting = computed(() => Boolean(agent.value && agent.value.guard === 'checking' && agent.value.waiting_for_prompt))
// What the launch's preparation reported and went on despite (job-3o6): a button in the bar unfolds the list below it.
const warnings = computed(() => agent.value?.launch_warnings ?? [])
const warningsOpen = ref(false)
const head = ref<HTMLElement | null>(null)
/** In a short window the unfolded list is below the edge of its box: the button and the list under it come into view. */
async function toggleWarnings(): Promise<void> {
  warningsOpen.value = !warningsOpen.value
  await nextTick()
  const box = head.value
  if (!box || !warningsOpen.value || box.scrollHeight <= box.clientHeight) return
  const button = box.querySelector('[data-testid=agent-warnings-toggle]')!
  box.scrollTop += button.getBoundingClientRect().top - box.getBoundingClientRect().top - 4
}
// The directory the agent works in now (job-gpf); where it started is said only once it has moved, in the tooltip.
const directoryTip = computed(() => {
  const a = agent.value
  if (!a) return ''
  return a.current_directory === a.directory ? a.current_directory : `${a.current_directory}\n${t('agent.startedIn', { directory: a.directory })}`
})
// The agent's program ended by itself and not cleanly (a clean end closes the tab, TerminalWorkspace.vue): the bar
// says how, in the place of the guard state, and the last screen stays until the user closes the tab. It is said
// once through the page's live region (TerminalWorkspace.vue), so the bar itself is not a live region.
const ended = computed(() => (props.tab.agent && session.state.status !== 'starting' ? endedOf(session.id, session.core) : undefined))
const endedText = computed(() => (ended.value ? agentEndText(t, t(`agent.cli.${ended.value.cli}`), ended.value) : ''))

// The view of an SSH session (the sessions panel's "Show"): read-only while agents may use the session, writable only
// while the user has paused it. The keys are refused in Rust as well (`terminal_input`).
const viewed = computed(() => (props.tab.view ? sessionOf(props.tab.view, terminalKind(props.tab), session.core) : undefined))
const paused = computed(() => Boolean(viewed.value?.paused))
/** The keyboard is in the other of two tabs: no words here may say that the keys come to this one. */
const back = computed(() => keysBack(props.tab.key))
// What the core answered when the control could not change hands, also by the shortcut (workspace.ts).
const problem = computed(() => (session.state.problem ? errorText(t, te, session.state.problem) : null))
// The question of ssh that this tab's session caused, when it is its turn (question-turn.ts): over the terminal, which
// waits for the answer unless the person is typing in it.
const asked = computed(() => questionOn(props.tab))
const inert = computed(() => Boolean(asked.value) && !calmOn(props.tab))
// An agent launch the core refused for its CLI: what to do on the core's computer, under the refusal. A refusal of the
// launch's preparation that the page knows (launch-texts.ts: Codex's keyring login, the guard hooks of Codex, Grok Build and Antigravity CLI) says itself
// in the place of the generic error, with what to do under it.
const refusal = computed(() => {
  const e = session.state.status === 'error' ? session.state.error : null
  const d = (e?.data && typeof e.data === 'object' ? e.data : {}) as Record<string, unknown>
  return e?.code === 'agent_start_failed' && typeof d.detail === 'string' ? refusalTexts(t, d.detail) : null
})
const cliFix = computed(() => {
  const e = session.state.status === 'error' ? session.state.error : null
  if (refusal.value) return refusal.value.fix
  if (!e || (e.code !== 'agent_cli_missing' && e.code !== 'agent_cli_not_logged_in')) return null
  const d = (e.data && typeof e.data === 'object' ? e.data : {}) as Record<string, unknown>
  return cliAdvice(t, {
    command: typeof d.command === 'string' ? d.command : null,
    installed: e.code === 'agent_cli_not_logged_in',
    outside_path: typeof d.outside_path === 'string' ? d.outside_path : null,
    detail: typeof d.detail === 'string' ? d.detail : null,
    login: e.code === 'agent_cli_not_logged_in' ? 'not_logged_in' : null,
    login_command: typeof d.login_command === 'string' ? d.login_command : null,
  })
})
watchEffect(() => {
  if (props.tab.view) session.term.options.disableStdin = !paused.value
})

// The person's own SSH session (design direct-connect.md 6.2, 6.4): its row once the core named it, the bar that says
// whose it is, and an agent's question for it under the bar. The person's keys reach it while it is theirs, or while
// they paused the conversation they handed it to (the core refuses them otherwise as well).
const personName = computed(() => props.tab.person?.name ?? null)
const personSession = computed(() => (props.tab.person ? personRow(terminalKind(props.tab), personName.value, session.core) : undefined))
// The core keeps the size of a session handed to an agent (terminal-session.ts `sizeFrozen`): once it is back with the
// person, the terminal fits its tab again.
watch(
  () => delegated(personSession.value),
  (now, before) => {
    if (before && !now) session.resumeFit()
  },
)
// A terminal that keeps its own size (a session's view, a person's session handed to an agent) scrolls when the tab is
// smaller. Its frame is then a tab stop of its own, since a terminal the person types in keeps the arrow keys.
const keepsSize = computed(() => Boolean(props.tab.view) || delegated(personSession.value))
const scrolls = computed(() => keepsSize.value && session.extent.overflows)
watch(keepsSize, () => session.resumeFit(), { flush: 'post' })
/** The frame takes the keyboard from the keyboard only: a click on its edge or scrollbar leaves it in the terminal. */
function frameFocused(): void {
  if (!host.value?.matches(':focus-visible')) session.focus()
}
function frameKey(e: KeyboardEvent): void {
  if (session.scrollByKey(e)) e.preventDefault()
}
/** The agent of this tab waits: it wants to connect outside its workspace. */
// Like `agent`, read again when the session's state changes, because its terminal id is no reactive value.
const connectAsked = computed(() => (props.tab.agent && session.state.status !== 'starting' ? connectAskOf(session.id, session.core) : undefined))
const personAsked = computed(() => (personName.value ? questionFor(terminalKind(props.tab), personName.value, session.core) : undefined))
watchEffect(() => {
  if (props.tab.person && personSession.value) session.term.options.disableStdin = !personTypes(personSession.value)
})
// The login of the person's own session, while it runs and when it did not succeed (connect-attempt.ts): the bar over the
// terminal says what it waits for and stops it. A prompt, or a menu that the login ended in, closes it. When the person
// typed and the core has seen neither (a connection shared with another ssh, a screen that does not rest), the bar says that and
// stays, until an agent asks for the session.
const attempt = computed(() => props.tab.person?.attempt ?? null)
const phase = computed(() => (attempt.value && isRunning(attempt.value) ? phaseOf(attempt.value) : null))
const loggingIn = computed(() => Boolean(phase.value && (personSession.value?.person?.custody ?? 'yours') === 'yours'))
const loginBar = ref<HTMLElement | null>(null)
// Before the bar leaves the page: its Cancel may have the keyboard.
watch(loggingIn, (on) => {
  if (!on && attempt.value?.outcome === 'connected' && loginBar.value?.contains(document.activeElement)) startHold({ typed: false, what: 'login', back: null })
})
const loginStep = computed(() => (phase.value === 'connecting' && attempt.value?.typed ? 'typed' : phase.value))
const loginFailed = computed(() => {
  const a = attempt.value
  if (!a || a.outcome !== 'ended' || a.cancelling) return false
  const s = session.state
  return s.status === 'error' || (s.status === 'ended' && (!a.typed || s.close?.exit_code === 255 || s.close?.signal != null))
})
const stopProblem = ref<string | null>(null)

/** Back to the Connect dialog with what was typed; this tab, which never had a session, goes. */
async function backToForm(): Promise<void> {
  const back = props.tab.person?.back
  await closeTab(props.tab.key)
  back?.()
}
async function stopLogin(): Promise<void> {
  const a = attempt.value
  if (!a || a.cancelling) return
  stopProblem.value = null
  try {
    if ((await cancelAttempt(a)) === 'cancelled') await backToForm()
  } catch (e) {
    stopProblem.value = t('connect.run.notStopped', { detail: errorText(t, te, asApiError(e)) })
  }
}
// The person said no to ssh's question: that is a cancel too, and the form comes back without an error.
watch(loginFailed, (failed) => {
  if (failed && attempt.value?.declined && props.tab.person?.back) void backToForm()
})

// The same actions as in the sessions panel, offered where the user is looking; the terminal gets the keyboard after
// both, as a remote desktop does (workspace.ts).
const take = () => setTerminalControl(props.tab, true)
const giveBack = () => setTerminalControl(props.tab, false)
/** The device's console this tab shows: what its bar says of the line, and whether the person's keys reach it. */
const consoleRow = computed(() => (viewed.value?.console ? viewed.value : personSession.value?.console ? personSession.value : undefined))
/** The console has ended: the line at the end of its terminal says so, and there is no control to take. */
const consoleOver = computed(() => terminalKind(props.tab) === 'console' && session.state.status === 'ended')
const consoleTypes = computed(() => (props.tab.view ? paused.value : personTypes(personSession.value)))

onMounted(() => {
  session.mayFocus = () => props.active
  session.setVisible(props.shown)
  if (host.value) void session.start(host.value)
})

// A tab that becomes visible has a size again: fit it. The tab that is worked in gets the keyboard (pane-keyboard.ts).
watch(
  () => [props.shown, props.active] as const,
  ([shown], [wasShown]) => {
    if (!shown) return session.setVisible(false)
    requestAnimationFrame(() => {
      // Shown and hidden again within a frame.
      if (!props.shown) return
      if (!wasShown) {
        session.setVisible(true)
        session.fitNow()
      }
      if (props.active && mayTakeKeyboard(panel.value)) session.focus()
    })
  },
)
</script>

<template>
  <section
    v-show="shown"
    ref="panel"
    class="term-panel"
    role="tabpanel"
    :aria-labelledby="`tabbtn-${tab.key}`"
    :data-testid="`panel-${tab.key}`"
    @mousedown="session.focus()"
  >
    <slot />
    <div v-if="ended" class="term-bar" data-tone="warning" data-testid="agent-ended" :data-reason="ended.reason" :data-exit-code="ended.exit_code ?? undefined">
      <Icon name="alert" />
      <span class="term-bar-text"><span data-testid="agent-ended-text">{{ endedText }}</span> {{ t('agent.ended.kept') }}</span>
      <button v-tip="withKeys(t('terminal.close'), 'closeTab')" type="button" class="btn btn-sm term-bar-end" data-testid="agent-ended-close" @click="closeTab(tab.key)">
        <Icon name="x" />{{ t('agent.ended.close') }}
      </button>
    </div>
    <CoreElsewhere v-else-if="away" :core="session.core" />
    <!-- The agent's bar and what unfolds under it: in a short window both scroll in one box, so the terminal keeps its rows. -->
    <div v-else-if="agent" ref="head" v-more class="term-head" :data-open="warningsOpen && warnings.length > 0">
      <p
        class="term-bar"
        :data-tone="agent.guard === 'guarded' ? 'success' : agent.guard === 'checking' ? 'neutral' : 'danger'"
        data-testid="agent-guard"
        :data-guard="agent.guard"
        :data-waiting="waiting"
        :data-ended="agent.ended"
      >
        <Icon :name="agent.guard === 'guarded' ? 'shieldCheck' : waiting ? 'message' : agent.guard === 'checking' ? 'clock' : 'shieldOff'" />
        <span v-if="agent.guard === 'guarded'">{{ t('agent.guard.guarded') }}</span>
        <span v-else-if="waiting" class="term-bar-text" data-testid="agent-waiting">{{ t('agent.guard.waiting', { cli: t(`agent.cli.${agent.cli}`) }) }}</span>
        <span v-else-if="agent.guard === 'checking'">{{ t('agent.guard.checking') }}</span>
        <span v-else><strong class="term-bar-strong">{{ t('agent.guard.notGuarded') }}</strong> {{ missing }}</span>
        <button
          v-if="warnings.length"
          type="button"
          class="btn btn-sm term-bar-warnings"
          :aria-expanded="warningsOpen"
          :aria-controls="`warnings-${tab.key}`"
          data-testid="agent-warnings-toggle"
          @click="toggleWarnings()"
        >
          <Icon name="alert" />{{ t('agent.warnings.show', { n: warnings.length }) }}<Icon :name="warningsOpen ? 'chevronDown' : 'chevronRight'" />
        </button>
        <span v-if="agent.workspace" v-tip="t('workspaces.agent.tip')" class="muted term-bar-workspace" data-testid="agent-workspace-shown" :data-workspace="agent.workspace.id">
          <Icon name="workspace" /><span class="visually-hidden">{{ t('workspaces.one') }} </span><span class="term-bar-workspace-name">{{ workspaceOf(t, agent.workspace) }}</span>
        </span>
        <span
          class="term-bar-end muted"
          :title="directoryTip"
          data-testid="agent-directory-shown"
          :data-directory="agent.current_directory"
          :data-moved="agent.current_directory !== agent.directory"
        >
          <Icon name="folder" /><span class="term-bar-label">{{ t('agent.directoryLabel') }}</span>
          <PathText :path="agent.current_directory" />
        </span>
      </p>
      <!-- The launch's warnings, folded under the bar until asked for: the launch sends them in English, and the page says
           the ones it knows in the user's language, their paths and names as code (launch-texts.ts). -->
      <section
        v-if="warnings.length"
        v-show="warningsOpen"
        v-more
        :id="`warnings-${tab.key}`"
        class="term-bar term-warnings"
        data-tone="warning"
        :aria-label="t('agent.warnings.title')"
        tabindex="0"
        data-testid="agent-warnings"
      >
        <ul class="term-warnings-list">
          <li v-for="(w, i) in warnings" :key="i" data-testid="agent-warning"><CodeText :parts="warningParts(t, w)" /></li>
        </ul>
      </section>
    </div>
    <div
      v-if="tab.view && !away && !consoleOver"
      class="term-bar"
      :data-tone="paused ? 'warning' : 'neutral'"
      data-testid="view-bar"
      :data-writable="paused"
    >
      <template v-if="!viewed">
        <Icon name="power" />
        <span data-testid="view-gone">{{ t('sessions.view.gone', { name: tab.view }) }}</span>
      </template>
      <template v-else-if="paused">
        <Icon name="keyboard" />
        <span class="term-bar-text" data-testid="view-writable" :data-aside="back ? 'true' : undefined">{{ back ? `${t('sessions.view.writableAside', { name: tab.view })} ${t('split.keyboardOther', { back })}` : t('sessions.view.writable', { name: tab.view }) }}</span>
        <ConsoleTools v-if="consoleRow" :row="consoleRow" :types="consoleTypes" @failed="(e) => (session.state.problem = e)" @sent="session.focus()" />
        <button type="button" v-tip="withKeys(t('sessions.control.giveBack'), 'desktopControl')" class="btn btn-sm btn-primary term-bar-end" data-testid="view-hand-back" aria-keyshortcuts="Control+Shift+D" @click="giveBack()">
          <Icon name="play" />{{ t('sessions.control.giveBack') }}
        </button>
      </template>
      <template v-else>
        <Icon name="lock" />
        <span class="term-bar-text" data-testid="view-readonly">{{ t('sessions.view.readonly', { name: tab.view }) }}</span>
        <span v-if="scrolls" class="muted" data-testid="view-scrolls">{{ t('sessions.view.scrolls') }}</span>
        <ConsoleTools v-if="consoleRow" :row="consoleRow" :types="consoleTypes" @failed="(e) => (session.state.problem = e)" @sent="session.focus()" />
        <button type="button" v-tip="withKeys(t('sessions.control.take'), 'desktopControl')" class="btn btn-sm term-bar-end" data-testid="view-pause" aria-keyshortcuts="Control+Shift+D" @click="take()">
          <Icon name="keyboard" />{{ t('sessions.control.take') }}
        </button>
      </template>
    </div>
    <template v-if="tab.person">
      <div v-if="loggingIn" ref="loginBar" class="term-bar" data-tone="neutral" data-testid="person-opening" :data-phase="phase">
        <Icon name="clock" />
        <span class="term-bar-text" role="status">{{ t(`person.login.${loginStep}`, { host: tab.person.host }) }}</span>
        <button type="button" class="btn btn-sm term-bar-end" :aria-disabled="phase === 'cancelling'" data-testid="person-login-cancel" @click="stopLogin()"><Icon name="x" />{{ t('person.login.cancel') }}</button>
      </div>
      <div v-else-if="loginFailed && tab.person.back" class="term-bar" data-tone="warning" data-testid="person-login-failed">
        <Icon name="alert" />
        <span class="term-bar-text">{{ t(session.state.status === 'error' ? 'person.login.notOpened' : 'person.login.failed', { host: tab.person.host }) }}</span>
        <button type="button" class="btn btn-sm btn-primary term-bar-end" data-testid="person-login-back" @click="backToForm()"><Icon name="plug" />{{ t('person.login.back') }}</button>
      </div>
      <PersonBar
        v-else-if="personSession && !consoleOver"
        :row="personSession"
        :kind="terminalKind(tab)"
        :back="back"
        @pause="take()"
        @resume="giveBack()"
        @returned="session.focus()"
      >
        <ConsoleTools v-if="consoleRow" :row="consoleRow" :types="consoleTypes" @failed="(e) => (session.state.problem = e)" @sent="session.focus()" />
      </PersonBar>
      <p v-if="stopProblem" class="term-status" data-tone="danger" role="alert" data-testid="person-login-problem"><Icon name="alert" />{{ stopProblem }}</p>
    </template>
    <p v-if="problem" class="term-status" data-tone="danger" role="alert" data-testid="view-problem"><Icon name="alert" />{{ problem }}</p>
    <!-- The terminal, and over its top the question its ssh asks (TabQuestion.vue); the terminal waits meanwhile. An
         agent's request for the person's own session sits there too (HandoverQuestion.vue), without stopping the
         terminal: the person may go on typing. -->
    <div class="term-stage">
      <div
        ref="host" @contextmenu="onTerminalContext($event, session.term)"
        class="term-host"
        :class="{ fixed: keepsSize }"
        :inert="inert || undefined"
        :tabindex="scrolls ? 0 : undefined"
        :role="scrolls ? 'group' : undefined"
        :aria-label="scrolls ? t('sessions.view.frame', { name: tab.view ?? personName ?? '' }) : undefined"
        data-testid="term-host"
        @focus.self="frameFocused"
        @keydown.self="frameKey"
      ></div>
      <TabQuestion v-if="asked" :key="itemKey(asked.core, asked.id)" :question="asked" :tab="tab" />
      <ConnectQuestion v-if="connectAsked" :key="connectKey(connectAsked)" :q="connectAsked" place="tab" />
      <HandoverQuestion v-if="tab.person && personAsked" :key="itemKey(personAsked.core, personAsked.id)" :q="personAsked" place="tab" />
      <TerminalSearch v-if="session.search.state.open" :session="session" :low="Boolean(asked || connectAsked || (tab.person && personAsked))" />
    </div>
    <LinkState v-if="session.state.status !== 'ended'" variant="mark" :core="session.core" />
    <div v-if="session.state.status === 'starting'" class="term-status">
      <LoadingState :label="tab.agent ? t('agent.starting') : t('terminal.starting')" :text="tab.agent ? t('agent.starting') : t('terminal.starting')" />
    </div>
    <p v-else-if="session.state.status === 'error' && session.state.error" class="term-status" data-tone="danger" role="alert">
      <Icon name="alert" />
      <span class="term-status-text">
        <span data-testid="terminal-error"><PlainText :text="refusal ? refusal.text : errorText(t, te, session.state.error)" lines /></span>
        <span v-if="cliFix" class="term-status-hint" data-testid="terminal-error-hint"><CodeText :parts="cliFix" /></span>
      </span>
    </p>
    <!-- An agent's tab says how it ended in the bar above; while its launch is still listed, its end is being settled. -->
    <p v-else-if="session.state.close && !ended && (!agent || away)" class="term-status" data-tone="neutral" role="status">
      <Icon name="power" /><span data-testid="close-reason">{{ closeText(t, session.state.close, terminalKind(tab) === 'console') }}</span>
    </p>
  </section>
</template>
