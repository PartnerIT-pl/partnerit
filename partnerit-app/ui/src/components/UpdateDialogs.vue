<script setup lang="ts">
// The dialogs of an update (job-q59c; the state and the flows are in update-state.ts). App.vue mounts this once, so the
// status bar of the workspace and the screen of a failed link open the same dialogs. One dialog at a time
// (ui-components/dialog):
//
//   - The run of an update. Its confirmation says, before anything happens: the step from one version to the other;
//     how it is done, in words (the Windows installer, the package manager, the release's package files, the AppImage
//     replaced, or a command in a terminal tab); what will ask for rights (UAC, polkit's password window, sudo in the
//     tab); that the local core is updated too and its terminals and agents end (a warning: it cannot be undone); that
//     the window closes and starts again without its tabs, also those of cores on other computers, what goes on running
//     and what can be shown again (job-rxth); and the linked cores that will stop linking with the window (or may, when the release names no protocols), by name
//     and host with their version (the window links only a compatible core). Cancel has the keyboard (the safe answer, ux-guide section 2) and Escape is Cancel; Update is
//     the primary button. Then the progress, as the window reports it: the steps (download, install, restart) with the
//     current one marked, the file with the bytes so far and the size, and a "Hide" that leaves the update running (the
//     status bar shows it, and opens this again). A failure says what happened and what to do in words by its code,
//     offers the terminal command the window names instead, keeps the window's English detail folded, and offers Try
//     again where trying again can help, or "Check for updates" where the newest version is not known. An update the window cannot carry out says why and leads to the release
//     page; a snap is updated by its store, so there the page is only for reading what is new.
//   - The restart into a version that is installed already (job-ks9z): an upgrade from outside the window. It says that the
//     window runs the older version, that the window comes back without its tabs, and what the upgrade itself does to the
//     core on this computer. The keyboard starts at Cancel; Restart the window is the primary button. Then the wait
//     for that core and the window's last words before it closes (also shown after an update by a command in a terminal,
//     when another dialog covers the notifications).
//   - A command to copy: an update of a core whose link is down (not compatible), or a terminal update with no core to open a tab on.
//     It names the computer it is for and says that sudo asks there; the window runs nothing.
//   - The core wizard's offer, for a core the wizard installed: where to start it.
//
// Each request of the person (a click on a version, Show in a notification) mounts the dialog anew (keyed by
// `updates.shown`), and a dialog the browser closes by itself is followed by the state (`dialogDismissed`), so a click
// never leaves a dialog set that is not shown (job-4sh4).
//
// Every step change puts the keyboard on the dialog's heading, so the new content is read from its start and the
// button that was pressed (gone with its step) does not drop the focus to the page; the confirmation puts it on Cancel.
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { coreAddress, coreLabel, cores } from '../cores'
import { ui } from '../panels'
import { answerConfirm, checkFromDialog, closeDialog, dialogDismissed, openReleasePage, restartWindow, retry, updates, updateTexts, type RunDialog } from '../update-state'
import type { Mismatch } from '../updates'
import ApproveButton from './ui/ApproveButton.vue'
import CopyCommand from './ui/CopyCommand.vue'
import DetailText from './ui/DetailText.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'
import StepTrail from './ui/StepTrail.vue'
import { checkedText } from '../updates'

const { t, te, n } = useI18n()

// The notifications are raised in update-state.ts, which has no translations of its own.
onMounted(() => {
  updateTexts.tabTitle = (core) => (core && core !== 'local' ? t('updates.tab.title', { host: hostOf(core) }) : t('updates.tab.titleLocal'))
  updateTexts.tabText = (core) => t(core === null ? 'updates.tab.textWindow' : 'updates.tab.text')
  updateTexts.restartReady = (version) => t('updates.restart.ready', { version })
  updateTexts.checked = (s) => checkedText(t, s)
  updateTexts.restartingTitle = t('updates.toast.restartingTitle')
  updateTexts.restartingText = t('updates.toast.restartingText')
  updateTexts.failedTitle = (target) => t(target === 'window' ? 'updates.toast.failedWindow' : 'updates.toast.failedCore')
  updateTexts.doneTitle = t('updates.toast.doneCore')
  updateTexts.show = t('updates.toast.show')
})

const run = computed(() => (updates.dialog?.kind === 'run' ? updates.dialog : null))
const command = computed(() => (updates.dialog?.kind === 'command' ? updates.dialog : null))
const wizard = computed(() => (updates.dialog?.kind === 'wizard' ? updates.dialog : null))

const heading = ref<HTMLElement | null>(null)
const runBody = ref<HTMLElement | null>(null)
watch(
  () => run.value?.step,
  async (step, before) => {
    if (!step || !before || step === before) return
    await nextTick()
    // The confirmation, after its plan was read: the safe answer has the keyboard, as when it opens at once.
    if (step === 'confirm') runBody.value?.querySelector<HTMLButtonElement>('[data-testid=update-cancel]')?.focus()
    else heading.value?.focus()
  },
)

/** A core's name for a sentence: its own name and, for one on another computer, the host. */
function hostOf(core: string | null): string {
  if (!core || core === 'local') return t('cores.local.name')
  const row = cores.view?.cores.find((c) => c.id === core)
  if (!row) return core
  return row.host ?? row.destination ?? coreLabel(t, row)
}

/** A core of the list of those that will stop matching: its name, and where it is when that says more. */
function mismatchName(m: Mismatch): string {
  if (m.transport === 'local') return t('cores.local.name')
  return m.name || m.host || m.core
}
/** Whether every core of the list is known to stop linking. A release that names no protocols leaves it open (`known`
 *  false): the list then says "may", and in a mixed list each row says which (job-q38c). */
const mismatchAllKnown = computed(() => (run.value?.mismatching ?? []).every((m) => m.known !== false))
function mismatchWhere(m: Mismatch): string | null {
  if (m.transport === 'local' || !m.host || m.host === m.name) return null
  const row = cores.view?.cores.find((c) => c.id === m.core)
  return (row && coreAddress(row)) || m.host
}

// ---- the run

const isCore = computed(() => run.value?.target === 'local_core')
const failure = computed(() => run.value?.failure ?? null)

const title = computed(() => {
  const d = run.value
  if (!d) return ''
  const to = d.to ?? '?'
  switch (d.step) {
    case 'blocked':
      return t('updates.run.blockedTitle', { to })
    case 'restart':
      return t('updates.restart.title', { to })
    case 'restarting':
      return t('updates.restart.runningTitle')
    case 'failed':
      if (d.restart) return t('updates.restart.failedTitle')
      return t(isCore.value ? 'updates.run.failedCoreTitle' : 'updates.run.failedTitle')
    case 'done':
      return t('updates.run.doneTitle', { to })
    case 'running':
    case 'starting':
      return t(isCore.value ? 'updates.run.runningCoreTitle' : 'updates.run.runningTitle', { to })
    default:
      return t(isCore.value ? 'updates.run.confirmCoreTitle' : 'updates.run.confirmTitle', { to })
  }
})

const HEAD_ICON: Record<string, IconName> = { failed: 'alert', blocked: 'info', done: 'check', restart: 'refresh', restarting: 'refresh' }
const headTone = computed(() => (run.value?.step === 'failed' ? 'danger' : undefined))

const methodText = (d: RunDialog) => (d.method && te(`updates.method.${d.method}`) ? t(`updates.method.${d.method}`) : t('updates.method.manual'))
const elevationText = (d: RunDialog) => {
  if (d.elevation === 'uac') return t('updates.elevation.uac')
  if (d.elevation === 'polkit') return t('updates.elevation.polkit')
  if (d.elevation === 'sudo') return t('updates.elevation.sudo')
  return t(d.method === 'installer' ? 'updates.elevation.noneInstaller' : 'updates.elevation.none')
}
const okText = computed(() => (run.value?.method === 'terminal' ? t('updates.run.okTerminal') : t('updates.run.ok', { to: run.value?.to ?? '' })))

// The progress: the steps of this kind of update, and where the window is.
type Phase = 'downloading' | 'installing' | 'restarting'
const phases = computed<Phase[]>(() => {
  const d = run.value
  // The package manager downloads by itself: the window reports no download of its own.
  const own = d?.method === 'package' ? [] : (['downloading'] as Phase[])
  return [...own, 'installing', ...(d?.target === 'window' ? (['restarting'] as Phase[]) : [])]
})
const phase = computed<Phase>(() => {
  const p = updates.progress?.phase
  return p === 'downloading' || p === 'installing' || p === 'restarting' ? p : phases.value[0]
})
const phaseIndex = computed(() => Math.max(0, phases.value.indexOf(phase.value)))
const stepNames = computed(() => phases.value.map((p) => t(`updates.phase.${p}`)))

/** Megabytes, with one decimal, in the interface's language. */
const mb = (bytes: number) => n(bytes / 1_000_000, { maximumFractionDigits: 1, minimumFractionDigits: 1 })
const download = computed(() => {
  const p = updates.progress
  if (p?.phase !== 'downloading' || typeof p.bytes !== 'number') return null
  return { file: p.file ?? '', bytes: p.bytes, total: typeof p.total === 'number' && p.total > 0 ? p.total : null }
})

// The failure: the words of its code, and whether trying again can help.
const RETRY = ['update_download_failed', 'update_checksum_mismatch', 'update_signature_missing', 'update_cancelled', 'update_not_authorized', 'update_install_failed', 'update_busy', 'failed']
const failureText = computed(() => {
  const f = failure.value
  if (!f) return ''
  if (run.value?.restart && te(`updates.restart.failure.${f.code}`)) return t(`updates.restart.failure.${f.code}`)
  return te(`updates.failure.${f.code}`) ? t(`updates.failure.${f.code}`) : t('updates.failure.other', { code: f.code })
})
/** The failure is that the newest version is not known: the check is the way on. */
const checkHelps = computed(() => failure.value?.code === 'update_check_unknown')
const canRetry = computed(() => Boolean(failure.value && RETRY.includes(failure.value.code)))
/** A failure the release page answers (no file for this computer, an installation the window cannot update). */
const releaseHelps = computed(() => ['update_no_asset', 'update_unavailable', 'appimage_not_writable', 'update_check_unknown', 'update_signature_missing'].includes(failure.value?.code ?? ''))

function cancel(): void {
  closeDialog()
}

// ---- the command and the wizard

const commandTitle = computed(() => (command.value?.core && command.value.core !== 'local' ? t('updates.command.title', { host: hostOf(command.value.core) }) : t('updates.command.titleLocal')))
const commandWhere = computed(() => (command.value?.core && command.value.core !== 'local' ? t('updates.command.where', { host: hostOf(command.value.core) }) : t('updates.command.whereLocal')))
/** The core cannot be reached (not compatible): it links again once its version is compatible. */
const commandUnlinked = computed(() => {
  const c = command.value?.core
  return Boolean(c && updates.cores[c] && !updates.cores[c].linked)
})
const commandBody = ref<HTMLElement | null>(null)
watch(command, async (c) => {
  if (!c) return
  await nextTick()
  // The command is what the dialog is for: its Copy has the keyboard.
  commandBody.value?.querySelector<HTMLButtonElement>('[data-testid=copy-command]')?.focus()
})

function openCores(): void {
  updates.dialog = null
  ui.settingsSection = 'cores'
  ui.settingsOpen = true
}
</script>

<template>
  <ModalDialog v-if="run" :key="`run-${updates.shown}`" labelledby="update-title" describedby="update-text" @cancel="cancel" @dismissed="dialogDismissed">
    <div ref="runBody" class="modal-body update-dialog" data-testid="update-dialog" :data-step="run.step" :data-target="run.target">
      <div class="modal-head" :data-tone="headTone">
        <Icon :name="HEAD_ICON[run.step] ?? 'arrowUp'" />
        <h2 id="update-title" ref="heading" tabindex="-1" data-testid="update-dialog-title">{{ title }}</h2>
      </div>
      <ScrollArea :label="t('updates.run.scroll')">
        <div id="update-text" class="stack">
          <!-- The confirmation: what the update does, before it does anything. -->
          <template v-if="run.step === 'confirm'">
            <dl class="facts update-facts">
              <dt>{{ t('updates.run.version') }}</dt>
              <dd>
                <span data-testid="update-from">{{ run.from ?? '?' }}</span>
                <span aria-hidden="true"> → </span><span class="visually-hidden"> {{ t('updates.run.toWord') }} </span>
                <span data-testid="update-to">{{ run.to }}</span>
              </dd>
              <dt>{{ t('updates.run.how') }}</dt>
              <dd data-testid="update-method" :data-method="run.method">{{ methodText(run) }}</dd>
              <dt>{{ t('updates.run.rights') }}</dt>
              <dd data-testid="update-elevation" :data-elevation="run.elevation ?? 'none'">{{ elevationText(run) }}</dd>
            </dl>
            <p v-if="run.localCore" class="message" data-tone="warning" data-testid="update-local-core">
              <Icon name="alert" /><span>{{ t(isCore ? 'updates.run.localCoreAlone' : run.method === 'terminal' ? 'updates.run.localCoreTerminal' : 'updates.run.localCore') }}</span>
            </p>
            <p v-if="run.restarts" data-testid="update-restarts">{{ run.method === 'terminal' ? t('updates.run.restartsTerminal') : t('updates.run.restarts', { to: run.to }) }}</p>
            <!-- What the restart takes from the person, on every route: the tabs, also those of cores on other computers. Show
                 works only in a core that links with the new version, so the text says so when the list below has any. -->
            <p v-if="run.restarts" data-testid="update-tabs">{{ t(`updates.run.${run.localCore ? 'tabsOther' : 'tabs'}${run.mismatching?.length ? 'Linking' : ''}`) }}</p>
            <section v-if="run.mismatching?.length" class="update-mismatch" data-testid="update-mismatch-list" aria-labelledby="update-mismatch-title">
              <h3 id="update-mismatch-title">{{ t(mismatchAllKnown ? 'updates.run.mismatchTitle' : 'updates.run.mismatchMaybeTitle', { n: run.mismatching.length }) }}</h3>
              <p class="muted">{{ t(mismatchAllKnown ? 'updates.run.mismatchText' : 'updates.run.mismatchMaybeText', { to: run.to }) }}</p>
              <ul class="update-mismatch-list">
                <li v-for="m in run.mismatching" :key="m.core" data-testid="update-mismatch" :data-core="m.core" :data-known="m.known">
                  <span class="update-mismatch-name">{{ mismatchName(m) }}</span>
                  <span v-if="mismatchWhere(m)" class="core-literal">{{ mismatchWhere(m) }}</span>
                  <span class="muted">{{ t(mismatchAllKnown ? 'updates.run.mismatchVersion' : m.known ? 'updates.run.mismatchWill' : 'updates.run.mismatchMay', { version: m.version }) }}</span>
                </li>
              </ul>
            </section>
          </template>

          <!-- The restart into the installed version: why, and what it does. -->
          <template v-else-if="run.step === 'restart'">
            <p data-testid="update-restart-installed">{{ t('updates.restart.installed', { from: run.from ?? '?', to: run.to ?? '?' }) }}</p>
            <!-- No list of cores that will stop linking comes with this question, so the text says where Show works. -->
            <p data-testid="update-restart-tabs">{{ t('updates.restart.tabs') }}</p>
            <p class="muted" data-testid="update-restart-core">{{ t('updates.restart.core') }}</p>
          </template>
          <div v-else-if="run.step === 'restarting'" role="status" data-testid="update-restarting" :data-phase="updates.progress?.phase === 'restarting' ? 'closing' : 'waiting'">
            <p>{{ updates.progress?.phase === 'restarting' ? t('updates.restart.closing') : t('updates.restart.waiting', { to: run.to ?? '?' }) }}</p>
          </div>

          <!-- Waiting for the window: the plan being read, or its answer to Update. -->
          <div v-else-if="run.step === 'loading' || run.step === 'starting'" role="status" data-testid="update-waiting">
            <LoadingState :label="t(run.step === 'loading' ? 'updates.run.loading' : 'updates.run.starting')" :text="t(run.step === 'loading' ? 'updates.run.loading' : 'updates.run.starting')" />
          </div>

          <!-- The progress. -->
          <template v-else-if="run.step === 'running' || run.step === 'done'">
            <StepTrail :steps="stepNames" :current="run.step === 'done' ? phases.length - 1 : phaseIndex" :finished="run.step === 'done'" working />
            <div class="update-progress" data-testid="update-progress" :data-phase="run.step === 'done' ? 'done' : phase">
              <!-- Read out when the step changes; the bytes, which change all the time, stand outside it. -->
              <div class="update-now" role="status">
                <p v-if="run.step === 'done'">{{ t('updates.phase.doneText', { to: run.to }) }}</p>
                <p v-else>
                  <strong data-testid="update-step">{{ t('updates.phase.stepOf', { n: phaseIndex + 1, total: phases.length }) }}</strong>
                  {{ ' ' }}
                  <template v-if="phase === 'downloading' && download">{{ t('updates.phase.downloadingFile') }} <span class="core-literal" data-word data-testid="update-file">{{ download.file }}</span></template>
                  <template v-else-if="phase === 'downloading'">{{ t('updates.phase.downloadingText') }}</template>
                  <template v-else-if="phase === 'installing'">{{ t(run.method === 'app_image' ? 'updates.phase.replacingText' : 'updates.phase.installingText') }}</template>
                  <template v-else>{{ t('updates.phase.restartingText', { to: run.to }) }}</template>
                </p>
                <p v-if="run.step === 'running' && phase === 'installing' && (run.elevation === 'polkit' || run.elevation === 'uac')" class="muted" data-testid="update-asks">{{ t(`updates.phase.asks.${run.elevation}`) }}</p>
              </div>
              <div v-if="run.step === 'running' && phase === 'downloading'" class="update-download">
                <progress
                  class="transfer-bar"
                  :max="download?.total ?? undefined"
                  :value="download?.total ? download.bytes : undefined"
                  :aria-label="t('updates.phase.downloading')"
                  data-testid="update-progress-bar"
                ></progress>
                <span v-if="download" class="muted" data-testid="update-bytes">{{ download.total ? t('updates.phase.bytes', { done: mb(download.bytes), total: mb(download.total) }) : t('updates.phase.bytesSoFar', { done: mb(download.bytes) }) }}</span>
              </div>
            </div>
            <p v-if="run.step === 'running' && phase !== 'restarting'" class="muted">{{ t(run.target === 'window' ? 'updates.run.keepWorking' : 'updates.run.keepWorkingCore') }}</p>
          </template>

          <!-- A failure, by its code. -->
          <template v-else-if="run.step === 'failed' && failure">
            <p class="message" data-tone="danger" role="alert" data-testid="update-failure" :data-code="failure.code">
              <Icon name="alert" /><span>{{ failureText }}</span>
            </p>
            <div v-if="failure.command" class="stack update-instead">
              <p>{{ t('updates.failure.instead') }}</p>
              <CopyCommand :command="failure.command" testid="update-failure-command" />
            </div>
            <details v-if="failure.detail" class="tools-failed-details" data-testid="update-details">
              <summary>{{ t('updates.failure.details') }}</summary>
              <code class="tools-failed-detail"><DetailText :text="`${failure.code}: ${failure.detail}`" /></code>
            </details>
          </template>

          <!-- An update the window cannot carry out. -->
          <template v-else-if="run.step === 'blocked'">
            <p class="message" data-tone="info" data-testid="update-blocked" :data-reason="run.blocked">
              <Icon name="info" /><span>{{ t(`updates.blocked.${run.blocked ?? 'manual'}`, { from: run.from ?? '?', to: run.to ?? '?' }) }}</span>
            </p>
          </template>
        </div>
      </ScrollArea>
      <div class="actions">
        <template v-if="run.step === 'confirm'">
          <button type="button" class="btn" autofocus data-testid="update-cancel" @click="answerConfirm(false)">{{ t('updates.run.cancel') }}</button>
          <ApproveButton own class="btn btn-primary" data-testid="update-ok" @approve="answerConfirm(true)"><Icon :name="run.method === 'terminal' ? 'terminal' : 'arrowUp'" />{{ okText }}</ApproveButton>
        </template>
        <template v-else-if="run.step === 'restart'">
          <button type="button" class="btn" autofocus data-testid="update-cancel" @click="cancel">{{ t('updates.restart.cancel') }}</button>
          <ApproveButton own class="btn btn-primary" data-testid="update-restart-ok" @approve="restartWindow()"><Icon name="refresh" />{{ t('updates.restart.ok') }}</ApproveButton>
        </template>
        <template v-else-if="run.step === 'loading' || run.step === 'starting'">
          <button type="button" class="btn" disabled data-testid="update-cancel">{{ t('updates.run.cancel') }}</button>
        </template>
        <template v-else-if="run.step === 'running' || run.step === 'restarting'">
          <button type="button" class="btn" data-testid="update-hide" @click="cancel">{{ t('updates.run.hide') }}</button>
        </template>
        <template v-else-if="run.step === 'failed'">
          <button type="button" class="btn" data-testid="update-close" @click="cancel">{{ t('updates.run.close') }}</button>
          <button v-if="releaseHelps" type="button" class="btn" data-testid="update-release-page" @click="openReleasePage"><Icon name="globe" />{{ t('updates.releasePage') }}</button>
          <button v-if="checkHelps" type="button" class="btn btn-primary" data-testid="update-check-first" @click="checkFromDialog"><Icon name="refresh" />{{ t('updates.check.button') }}</button>
          <button v-if="canRetry" type="button" class="btn btn-primary" data-testid="update-retry" @click="retry"><Icon name="refresh" />{{ t('updates.run.retry') }}</button>
        </template>
        <template v-else-if="run.step === 'blocked'">
          <button type="button" class="btn" autofocus data-testid="update-close" @click="cancel">{{ t('updates.run.close') }}</button>
          <button v-if="run.blocked === 'no_release_file'" type="button" class="btn" data-testid="update-check-first" @click="checkFromDialog"><Icon name="refresh" />{{ t('updates.check.again') }}</button>
          <!-- The store brings the snap: the page is only for reading there. -->
          <button v-if="run.blocked === 'snap'" type="button" class="btn" data-testid="update-release-page" @click="openReleasePage"><Icon name="globe" />{{ t('updates.whatsNew', { to: run.to ?? '?' }) }}</button>
          <button v-else type="button" class="btn btn-primary" data-testid="update-release-page" @click="openReleasePage"><Icon name="globe" />{{ t('updates.releasePage') }}</button>
        </template>
        <template v-else>
          <button type="button" class="btn" autofocus data-testid="update-close" @click="cancel">{{ t('updates.run.close') }}</button>
        </template>
      </div>
    </div>
  </ModalDialog>

  <ModalDialog v-else-if="command" :key="`command-${updates.shown}`" labelledby="update-command-title" describedby="update-command-text" closedby="any" @cancel="cancel" @dismissed="dialogDismissed">
    <div ref="commandBody" class="modal-body update-dialog" data-testid="update-command-dialog" :data-core="command.core ?? 'local'">
      <div class="modal-head">
        <Icon name="terminal" />
        <h2 id="update-command-title" data-testid="update-command-title">{{ commandTitle }}</h2>
      </div>
      <div id="update-command-text" class="stack">
        <p>{{ commandWhere }}</p>
        <CopyCommand :command="command.command" testid="update-command" />
        <p v-if="command.core === null" data-testid="update-command-restarts">{{ t('updates.command.restarts') }}</p>
        <p v-if="commandUnlinked" class="muted" data-testid="update-command-relink">{{ t('updates.command.relink') }}</p>
      </div>
      <div class="actions">
        <button type="button" class="btn" data-testid="update-command-close" @click="cancel">{{ t('updates.run.close') }}</button>
      </div>
    </div>
  </ModalDialog>

  <ModalDialog v-else-if="wizard" :key="`wizard-${updates.shown}`" labelledby="update-wizard-title" describedby="update-wizard-text" closedby="any" @cancel="cancel" @dismissed="dialogDismissed">
    <div class="modal-body update-dialog" data-testid="update-wizard-dialog" :data-core="wizard.core">
      <div class="modal-head">
        <Icon name="server" />
        <h2 id="update-wizard-title" data-testid="update-wizard-title">{{ t('updates.wizard.title', { host: hostOf(wizard.core) }) }}</h2>
      </div>
      <div id="update-wizard-text" class="stack">
        <p>{{ t('updates.wizard.text', { host: hostOf(wizard.core), to: wizard.target ?? updates.status?.latest ?? '' }) }}</p>
        <p class="muted">{{ t('updates.wizard.how') }}</p>
      </div>
      <div class="actions">
        <button type="button" class="btn" autofocus data-testid="update-wizard-close" @click="cancel">{{ t('updates.run.close') }}</button>
        <button type="button" class="btn btn-primary" aria-haspopup="dialog" data-testid="update-wizard-open" @click="openCores"><Icon name="sliders" />{{ t('updates.wizard.open') }}</button>
      </div>
    </div>
  </ModalDialog>
</template>
