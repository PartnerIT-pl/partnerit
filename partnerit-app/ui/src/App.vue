<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, shownCore } from './api'
import { resetAudit } from './audit'
import { services, initServices, resetInbox } from './services'
import { initFiles } from './files'
import { initDisplays } from './display'
import { resetInboxView } from './inbox'
import { clearToasts, live } from './notify'
import { offerWaiting } from './question-turn'
import { connectAsks, connectKey, initConnectAsks, resetConnectAsks, type ConnectQuestion } from './workspace-questions'
import { closeAgentStart, initApprovalNotice, openAsked, openSide, showView, ui } from './panels'
import { app, initAppState } from './state'
import { errorText } from './text'
import { activate, personTabOf, resetWorkspace } from './workspace'
import { activeCore, coreLabel, initCores } from './cores'
import { watchControl } from './control-notice'
import KeyboardHold from './components/KeyboardHold.vue'
import CoreLinkFailed from './components/CoreLinkFailed.vue'
import ContentMenu from './components/ContentMenu.vue'
import CoreQuestionDialog from './components/CoreQuestionDialog.vue'
import CoreSetup from './components/CoreSetup.vue'
import LoginScreen from './components/LoginScreen.vue'
import ModeChoice from './components/ModeChoice.vue'
import HostSystemDialog from './components/HostSystemDialog.vue'
import PasswordDialog from './components/PasswordDialog.vue'
import RdpPromptDialog from './components/RdpPromptDialog.vue'
import ConsolePromptDialog from './components/ConsolePromptDialog.vue'
import VncPromptDialog from './components/VncPromptDialog.vue'
import WebPromptDialog from './components/WebPromptDialog.vue'
import SettingsDialog from './components/SettingsDialog.vue'
import SshLinkNotice from './components/SshLinkNotice.vue'
import SshLinkPromptDialog from './components/SshLinkPromptDialog.vue'
import { initSshLink } from './ssh-link'
import TerminalWorkspace from './components/TerminalWorkspace.vue'
import UpdateDialogs from './components/UpdateDialogs.vue'
import WhatsNewDialog from './components/WhatsNewDialog.vue'
import { initUpdates } from './update-state'
import LoadingState from './components/ui/LoadingState.vue'
import Icon from './components/ui/Icon.vue'
import BrandLockup from './components/ui/BrandLockup.vue'
import { initDesktopTheme } from './desktop-theme'
import { initKb, resetKb } from './kb'
import { initIssues, resetIssues } from './issues'
import { initWorkspaces, resetWorkspaces } from './workspace-scope'
import { initRegistry, registry, resetRegistry } from './registry'
import { initHostMerges } from './host-merge-follow'
import { initTools } from './tools'
import { initLink } from './link'
import { resetAccess } from './access'
import { initConnectAttempts, resetConnectAttempts } from './connect-attempt'
import { initHostQuestions, resetHostQuestions } from './host-questions'
import { handover, initPersonSessions, questionKey, resetPersonSessions, type HandoverQuestion } from './person-sessions'
import { agentTab, askerWords, readinessWords } from './person-text'
import { connectFromHere } from './access'
import { initQuestionOwner } from './question-owner'
import { initTabWindows, useTabWords } from './tab-moves'
import { isTabWindow } from './window-kind'

const { t, te } = useI18n()
/** A window of tabs shows the tabs it has and asks their questions; everything else is the main window's. */
const main = !isTabWindow()
useTabWords(t, te)
const failure = ref<string | null>(null)

/** The start-up screen names the core being linked, once there is one: "Linking the PartnerIT core Rdzeń…". */
const startingText = computed(() => {
  const core = activeCore()
  if (app.state?.core?.state === 'connecting' && app.state.core.waiting_for === 'key_store') return t('cores.waitingKeyStore')
  if (app.state?.core?.state !== 'connecting' || !core) return t('login.starting')
  return core.transport === 'local' ? t('cores.linkingLocal') : t('cores.linking', { name: coreLabel(t, core) })
})

/** The link to the active core failed and the screen of a failed link stands for the screen the person is on. */
const linkFailed = computed(() => {
  const s = app.state
  if (s?.core?.state !== 'failed') return false
  return s.screen === 'starting' || (s.screen === 'login' && !s.core.reconnect)
})

// A question that waits for the person to stop typing (question-turn.ts) is offered in a notification.
offerWaiting(t, te)

onMounted(async () => {
  // Following the desktop theme is optional: a failure here must not stop the window.
  void initDesktopTheme().catch(() => {})
  try {
    // ssh's questions for a link over SSH come while the window starts: they are listened to first. The link, the updates
    // and the display sessions are the main window's.
    if (main) await initSshLink()
    await initAppState()
    // The window's version against the newest release (asked for only by a press, update-state.ts); never stops the window.
    if (main) void initUpdates().catch(() => {})
    // The list of cores is shown in the settings and the status bar; a window that cannot read it still works.
    await initCores().catch(() => {})
    // Which of the questions are this window's (question-owner.ts), before the first of them is read.
    await initQuestionOwner()
    await initServices()
    if (main) await initApprovalNotice()
    // The progress of file transfers and the downloads web sessions keep (files.ts).
    await initFiles()
    // Where display sessions are shown, a tab or a separate window (display.ts).
    if (main) await initDisplays()
    // The link's measurements, the steps refused while no window was attached, the events the page missed (link.ts).
    await initLink()
    watchControl(t)
    await initTools()
    // Before the knowledge base: its change event follows the merge that it is about.
    await initHostMerges()
    await initRegistry()
    await initKb()
    await initWorkspaces()
    await initIssues()
    // The person's own sessions: agents' requests for them and their returns (person-sessions.ts). A core without them
    // does not stop the window.
    await initConnectAttempts().catch(() => {})
    initConnectAsks(
      (q) => ({
        title: t('workspaces.ask.title', { agent: askerWords(t, { ...q.agent, workspace: null }, q.core) }),
        text: [q.hosts.map((h) => h.name).join(', '), q.address].filter(Boolean).join(' · '),
        answer: t('person.toast.answer'),
      }),
      showConnectAsk,
    )
    // Whether a session's machine is a host that is known (host-questions.ts).
    await initHostQuestions().catch(() => {})
    await initPersonSessions(
      {
        asks: (agent, session) => t('person.toast.asks', { agent, session }),
        purpose: (purpose) => t('person.toast.purpose', { purpose }),
        answer: t('person.toast.answer'),
        returned: (agent, session) => t('person.toast.returned', { agent, session }),
        agent: (h) => askerWords(t, h, shownCore()),
        notReady: (session) => t('person.outcome.notReady', { session }),
        why: (reason) => readinessWords(t, reason),
        timedOut: (session) => t('person.outcome.timedOut', { session }),
        timedOutText: (agent) => t('person.outcome.timedOutText', { agent }),
      },
      showQuestion,
    ).catch(() => {})
    // Last: a tab is taken only by a window that is ready for it. A window that cannot read which tabs are where keeps its own.
    await initTabWindows((ask) => openAsked(ask, connectFromHere)).catch((e) => {
      if (!main) throw e
    })
  } catch (e) {
    failure.value = errorText(t, te, asApiError(e))
  }
})

/** The notification's Answer: the session's tab when it is open, else the Sessions panel; Refuse takes the keyboard. */
function showQuestion(q: HandoverQuestion): void {
  const tab = personTabOf(q.protocol, q.session, q.core ?? null)
  if (tab) activate(tab.key)
  else openSide('sessions')
  handover.focusKey = questionKey(q)
}

/** The same for an agent that wants to connect outside its workspace: the question is on the agent's own tab. */
function showConnectAsk(q: ConnectQuestion): void {
  const tab = agentTab(q.agent, q.core)
  if (tab) {
    showView(null)
    activate(tab.key)
  } else openSide('sessions')
  connectAsks.focusKey = connectKey(q)
}

// The login ended (logout, revocation, the offline time ran out): the terminals are gone in Rust.
watch(
  () => app.state?.screen,
  (screen) => {
    if (screen !== 'workspace') {
      services.panelOpen = false
      services.sessionsOpen = false
      closeAgentStart()
      ui.workspacesOpen = false
      ui.shortcutsOpen = false
      ui.whatsNewOpen = false
      // The settings were opened on the screen that has just gone.
      ui.settingsOpen = false
      clearToasts()
      resetAudit()
      resetInbox()
      resetInboxView()
      resetKb()
      resetIssues()
      resetWorkspaces()
      resetRegistry()
      resetAccess()
      resetPersonSessions()
      resetConnectAsks()
      resetHostQuestions()
      resetConnectAttempts()
      void resetWorkspace()
    }
  },
)
</script>

<template>
  <main v-if="failure" class="center-screen">
    <div class="center-column">
      <h1 class="brand-heading"><BrandLockup /><span class="visually-hidden">{{ t('app.title') }}</span></h1>
      <p class="message" data-tone="danger" data-testid="app-error"><Icon name="alert" /><span>{{ failure }}</span></p>
    </div>
  </main>
  <!-- A window of tabs has nothing to show before the workspace is there; the main window says why. -->
  <main v-else-if="!main && app.state?.screen !== 'workspace'" class="center-screen" data-testid="starting">
    <LoadingState :label="t('tabWindow.starting')" :text="t('tabWindow.starting')" />
  </main>
  <!-- The core could not be linked, or its link was lost: why, and what can be done. On the login screen too when the
       link ended for good (another window took the core over, or no retry is coming): the login goes through the core,
       so the form could not work. A broken link that is being linked again keeps the login screen, which says so. -->
  <CoreLinkFailed v-else-if="linkFailed" />
  <main v-else-if="!app.state || app.state.screen === 'starting'" class="center-screen" data-testid="starting">
    <div class="center-column center-column-brief">
      <h1 class="brand-heading"><BrandLockup /><span class="visually-hidden">{{ t('app.title') }}</span></h1>
      <LoadingState :label="startingText" :text="startingText" />
      <SshLinkNotice />
    </div>
  </main>
  <!-- The work mode is not chosen yet: nothing else is offered, and no work has started. -->
  <ModeChoice v-else-if="app.state.screen === 'mode_choice'" />
  <!-- No core was found and none is registered: the registration of a core. -->
  <CoreSetup v-else-if="app.state.screen === 'core_setup'" />
  <LoginScreen v-else-if="app.state.screen === 'login'" />
  <TerminalWorkspace v-else-if="app.state.screen === 'workspace'" />
  <PasswordDialog v-if="app.state?.screen === 'workspace'" />
  <!-- A question of ssh while a core is linked over SSH: on the starting screen, over the registration of a core, over
       the workspace while a broken link is linked again. It goes before every other question. -->
  <SshLinkPromptDialog v-if="main && app.state" />
  <!-- A question of the linked core (a pairing to confirm) can come on any screen. -->
  <CoreQuestionDialog v-if="main && app.state" />
  <!-- An RDP question: of a session in the workspace, or of the window's RDP link to a core on any screen (the
       registration of an RDP core, the start, the login screen while the link is made again). -->
  <RdpPromptDialog v-if="app.state" />
  <VncPromptDialog v-if="app.state?.screen === 'workspace'" />
  <ConsolePromptDialog v-if="app.state?.screen === 'workspace'" />
  <WebPromptDialog v-if="app.state?.screen === 'workspace'" />
  <!-- Which system a new host is in. A notification opens it over any tab, so it does not stand in the Systems view: a dialog
       inside a view that is not on screen is not seen, and still makes the rest of the window inert. -->
  <HostSystemDialog v-if="app.state?.screen === 'workspace' && registry.dialog" :key="registry.dialog.key" />
  <!-- The menu of selected text and of a terminal. -->
  <ContentMenu />
  <!-- The keyboard after a question that closed by itself. -->
  <KeyboardHold />
  <!-- The settings open from the workspace (the Menu of the top bar and the work mode in the status bar) and from the login screen. -->
  <SettingsDialog v-if="main && ui.settingsOpen && app.state" @close="ui.settingsOpen = false" />
  <!-- The dialogs of an update: opened from the status bar and from the screen of a failed link (UpdateDialogs.vue). -->
  <UpdateDialogs v-if="main && app.state" />
  <!-- The release notes of the window's version, from "What's new?" in the status bar. -->
  <WhatsNewDialog v-if="main && ui.whatsNewOpen && app.state?.screen === 'workspace'" @close="ui.whatsNewOpen = false" />
  <!-- The two live regions exist from the start, so what is put in them later is announced (notify.ts). -->
  <div class="visually-hidden" aria-live="polite" data-testid="live-polite">{{ live.polite }}</div>
  <div class="visually-hidden" aria-live="assertive" data-testid="live-assertive">{{ live.assertive }}</div>
</template>
