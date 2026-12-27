<script setup lang="ts">
// The screen shown while the window cannot link its PartnerIT core (`app_state.core` `failed`): the core could not be
// started or linked, or a link that was up has ended (`core_link_lost`), or the core stopped (`core_link_stopped`: a
// person's "end all and stop", a stop signal, a change of its work mode). It names the core and says why in words
// (`cores.link.<code>`); the window's English detail is under "Technical details", folded. After a takeover the
// reason names the other window and how it is linked (`taken_over`), so the detail, which says only that in
// English, is left out. The actions:
//   - "Try again" links the core in use again (`core_link_retry`: the settings file is not rewritten; a
//     stopped core is started again where linking starts it, and linked when it runs); after another
//     window took the core over (`core_link_taken_over`) the same command takes it back, and the button says so: the
//     other window then loses the core, as this one did;
//   - "Pair again…" for a WSS core whose certificate is not the pinned one or whose key it no longer accepts: the
//     registration starts on the WSS step with the core's address typed (CoreAddDialog.vue);
//   - "Cores and settings…": the settings, opened at the list of cores (use another core, add or remove one, or change
//     the work mode, which is what `core_other_mode` asks for);
//   - for a core whose link protocol is not compatible with the window's (`version_mismatch`, job-q59c, job-q38c): the
//     versions of both, which side is too old (`update`), "Update this window to <version>…" when a newer release exists,
//     and "Update the core…" when the core can be updated (its command to copy, the core wizard, or the local core's
//     package update): the update dialogs of UpdateDialogs.vue. The side that is too old comes first and is the primary
//     action, since it is the step that repairs the link; while the newest version is not known and is what the update
//     needs, "Check for updates" stands in its place, and a check that failed says how to go on without it; "Try again" alone would fail the same way.
// The screen opens with the keyboard on its heading, as a view that has just opened does; the reason is in the same
// region, so it is read next.
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, coresApi, type CoreLinkState } from '../api'
import { activeCore, coreAddress, coreErrorText, coreLabel, LINK_ENDED, linkReasonOf, transportText } from '../cores'
import { ui } from '../panels'
import { app } from '../state'
import CoreAddDialog from './CoreAddDialog.vue'
import BrandLockup from './ui/BrandLockup.vue'
import DetailText from './ui/DetailText.vue'
import Icon from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'
import { focusHeir } from '../focus-heir'
import { showWhole } from '../scroll-ends'
import { offerOf, openCoreUpdate, openWindowUpdate, refreshCore, restartVersion, updates, windowState } from '../update-state'
import { checkedText, checkOffered } from '../updates'
import UpdateCheckButton from './UpdateCheckButton.vue'

const { t, te } = useI18n()
/** The link failures a new pairing of a WSS core repairs. */
const REPAIR = ['untrusted_certificate', 'window_key_not_accepted']

const failed = computed(() => app.state!.core as Extract<CoreLinkState, { state: 'failed' }>)
const takenOver = computed(() => failed.value.code === 'core_link_taken_over')
/** A link that was up and ended (lost, taken over, the core stopped): a warning, not a fault to repair. */
const ended = computed(() => LINK_ENDED.includes(failed.value.code))
const TITLES: Record<string, string> = {
  core_link_lost: 'cores.failed.lostTitle',
  core_link_taken_over: 'cores.failed.takenTitle',
  core_link_stopped: 'cores.failed.stoppedTitle',
}
const title = computed(() => t(TITLES[failed.value.code] ?? 'cores.failed.title'))
const core = computed(() => activeCore())
const address = computed(() => (core.value ? coreAddress(core.value) : null))
const repairable = computed(() => core.value?.transport === 'wss' && REPAIR.includes(failed.value.code))
/** What the person can do about it, where the reason alone does not say. */
const advice = computed(() => {
  const { code, update } = failed.value
  // The window's newer version is installed already: a restart is what is left (job-ks9z).
  if (code === 'version_mismatch' && update === 'window' && restartVersion()) return t('cores.failed.adviceRestart', { version: restartVersion() })
  if (code === 'version_mismatch' && update) return t(`cores.failed.adviceUpdate.${update}`)
  return te(`cores.failed.advice.${code}`) ? t(`cores.failed.advice.${code}`) : null
})

const heading = ref<HTMLElement | null>(null)
const retrying = ref(false)
const problem = ref<string | null>(null)
const pairing = ref(false)

const reasonEl = ref<HTMLElement | null>(null)
onMounted(() => {
  heading.value?.focus()
  void showWhole(() => reasonEl.value)
})
// The core's name and address are read after the screen opens and stand above the reason; another reason can come too.
watch(
  () => [failed.value?.code, core.value?.id],
  () => void showWhole(() => reasonEl.value),
)

// A core whose version is not compatible: what each side runs, and the updates that make them compatible.
const mismatch = computed(() => failed.value.code === 'version_mismatch')
watch(
  () => [mismatch.value, core.value?.id, updates.status?.check] as const,
  ([on, id]) => {
    if (on && id && updates.status) void refreshCore(id)
  },
  { immediate: true },
)
const corePart = computed(() => (core.value ? updates.cores[core.value.id] : undefined))
const windowOutdated = computed(() => mismatch.value && (windowState() === 'outdated' || restartVersion() !== null))
const coreUpdatable = computed(() => mismatch.value && failed.value.update !== 'window' && offerOf(core.value?.id) === 'update' && corePart.value?.method !== 'manual')
/** The update offered first and as the primary action: the side the core named as too old, else the window's. */
const firstUpdate = computed<'window' | 'core' | null>(() => {
  const wanted = failed.value.update ?? 'window'
  if (wanted === 'core' && coreUpdatable.value) return 'core'
  if (windowOutdated.value) return 'window'
  return coreUpdatable.value ? 'core' : null
})

/** The update that repairs the link needs the newest version: the window's, or the files of the core's package. */
const checkable = computed(() => {
  if (!mismatch.value || windowOutdated.value || !checkOffered(updates.status)) return false
  const forWindow = failed.value.update === 'window' || (!failed.value.update && !coreUpdatable.value)
  return forWindow || offerOf(core.value?.id) === 'check'
})
const checkFailed = computed(() => checkable.value && updates.status?.check === 'failed')
const checkFailedText = computed(() => {
  if (!checkFailed.value || !updates.status) return ''
  if (failed.value.update === 'core') return checkedText(t, updates.status)
  return t(updates.status.problem === 'not_reached' ? 'updates.check.failedWindow' : 'updates.check.refusedWindow')
})
/** What the check found about this window, beside its version. */
const windowNote = computed(() => {
  if (windowState() === 'outdated') return t('updates.failed.newest', { latest: updates.status?.latest })
  return checkable.value && windowState() === 'current' ? t('updates.bar.current') : ''
})
const actions = ref<HTMLElement | null>(null)
focusHeir(actions, () => [checkable.value, firstUpdate.value], '.btn-primary')

async function retry(): Promise<void> {
  if (retrying.value) return
  problem.value = null
  retrying.value = true
  try {
    await coresApi.retryLink()
  } catch (e) {
    problem.value = coreErrorText(t, te, asApiError(e))
  } finally {
    retrying.value = false
  }
}

function openCores(): void {
  ui.settingsSection = 'cores'
  ui.settingsOpen = true
}
</script>

<template>
  <main class="center-screen" data-testid="core-link-failed" :data-code="failed.code">
    <div class="core-column core-failed">
      <header class="mode-head">
        <p class="mode-brand"><BrandLockup /><span class="visually-hidden">{{ t('app.title') }}</span></p>
        <h1 ref="heading" tabindex="-1" data-testid="core-failed-title">{{ title }}</h1>
      </header>
      <dl v-if="core" class="facts core-failed-facts" data-testid="core-failed-core">
        <dt>{{ t('cores.failed.core') }}</dt>
        <dd>{{ coreLabel(t, core) }}</dd>
        <dt>{{ t('cores.failed.reached') }}</dt>
        <dd>
          {{ transportText(t, core) }}<template v-if="address"><span aria-hidden="true"> · </span><span class="core-literal">{{ address }}</span></template>
        </dd>
      </dl>
      <div ref="reasonEl" class="message" :data-tone="ended ? 'warning' : 'danger'" data-testid="core-failed-reason">
        <Icon name="alert" />
        <div class="stack">
          <p data-testid="core-failed-why">{{ linkReasonOf(t, te, failed, core?.transport) }}</p>
          <p v-if="advice"><PlainText :text="advice" /></p>
        </div>
      </div>
      <dl v-if="mismatch && updates.status" class="facts core-failed-facts" data-testid="core-failed-versions">
        <dt>{{ t('updates.failed.window') }}</dt>
        <dd data-testid="core-failed-window-version">{{ updates.status.window.version }}<template v-if="windowNote"> · {{ windowNote }}</template></dd>
        <dt>{{ t('updates.failed.core') }}</dt>
        <dd data-testid="core-failed-core-version">{{ corePart?.version ?? t('updates.failed.unknownVersion') }}</dd>
      </dl>
      <p v-if="checkFailed" class="field-hint core-failed-check" data-testid="core-failed-check-failed"><Icon name="cloudOff" /><span>{{ checkFailedText }}</span></p>
      <details v-if="failed.detail && !failed.taken_over" class="tools-failed-details" data-testid="core-failed-details">
        <summary>{{ t('cores.failed.details') }}</summary>
        <code class="tools-failed-detail"><DetailText :text="`${failed.code}: ${failed.detail}`" /></code>
      </details>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="core-failed-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <div ref="actions" class="actions">
        <button v-if="repairable" type="button" class="btn btn-primary" aria-haspopup="dialog" data-testid="core-failed-repair" @click="pairing = true">
          <Icon name="key" />{{ t('cores.list.repair') }}
        </button>
        <button v-if="firstUpdate === 'core'" type="button" class="btn btn-primary" aria-haspopup="dialog" data-testid="core-failed-update-core" @click="openCoreUpdate(corePart!)">
          <Icon name="arrowUp" />{{ t('updates.failed.updateCore') }}
        </button>
        <button v-if="windowOutdated" type="button" :class="['btn', firstUpdate === 'window' ? 'btn-primary' : '']" aria-haspopup="dialog" data-testid="core-failed-update-window" @click="openWindowUpdate">
          <Icon :name="restartVersion() ? 'refresh' : 'arrowUp'" />{{ restartVersion() ? t('updates.restart.window', { version: restartVersion() }) : t('updates.failed.updateWindow', { latest: updates.status?.latest }) }}
        </button>
        <button v-if="coreUpdatable && firstUpdate !== 'core'" type="button" class="btn" aria-haspopup="dialog" data-testid="core-failed-update-core" @click="openCoreUpdate(corePart!)">
          <Icon name="arrowUp" />{{ t('updates.failed.updateCore') }}
        </button>
        <UpdateCheckButton v-if="checkable" :class="firstUpdate || updates.status?.check === 'done' ? '' : 'btn-primary'" />
        <button type="button" :class="['btn', repairable || firstUpdate || (checkable && updates.status?.check !== 'done') ? '' : 'btn-primary']" :aria-disabled="retrying" data-testid="core-failed-retry" @click="retry">
          <Icon name="refresh" />{{ retrying ? t('cores.failed.retrying') : takenOver ? t('cores.failed.takeBack') : t('cores.failed.retry') }}
        </button>
        <button type="button" class="btn" aria-haspopup="dialog" data-testid="core-failed-cores" @click="openCores">
          <Icon name="sliders" />{{ t('cores.failed.cores') }}
        </button>
      </div>
    </div>
  </main>
  <CoreAddDialog
    v-if="pairing && core"
    activate
    :preset="{ name: core.name ?? undefined, host: core.host, port: core.port, account: core.account, behindProxy: core.behind_proxy, connectAtStart: core.connect_at_start }"
    @close="pairing = false"
    @done="pairing = false"
  />
</template>
