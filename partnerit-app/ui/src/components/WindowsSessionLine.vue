<script setup lang="ts">
// The lines under a display session's bar (DisplayStage.vue) about the Windows session of a core linked over WSS
// (windows-session.ts). Such a core runs in the account's console session; while that session is locked or
// disconnected its display sessions show nothing. The window can open the session over Remote Desktop, without a
// picture, so they work again.
//
//   - disconnected: what happened and the two ways back (sign in at the computer, or open it from here), with the
//     action "Open the session over Remote Desktop", which asks first (WindowsSessionConfirm.vue). While it opens the
//     line names the computer and offers "Cancel" (the certificate and the password are the RDP questions,
//     RdpPromptDialog.vue, with a Cancel of their own). While another account is signed in at the computer, Windows holds
//     the logon with a dialog this connection cannot show (`held`): the line then says so in the warning tone, names
//     what helps (an answer at that computer, the other account signing out, or waiting) and keeps "Cancel"; the English `detail` of the dialog is not
//     shown, its meaning is in the text of each `held` value. Once it is open and the picture is not back yet, the line says
//     it comes back in a moment.
//   - open: one quiet line that the window holds the session and the computer shows the lock screen meanwhile, with
//     "Close the connection".
//   - the outcome: an error of the opening (for an unreachable Remote Desktop port, what to do instead), or why the
//     connection closed by itself; it stays until the person puts it away or tries again.
//
// The text of each line is a polite live region of its own; the buttons are outside it, so a change is announced
// without the buttons' names. After the question is confirmed, and after Cancel, the keyboard goes to the line that
// says what happens (the button it came from is gone by then). The computer is the one the window names for the
// connection; before it has said one, the core's row names it.
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { coreErrorText, coreRow } from '../cores'
import { cancelWindowsSession, closeWindowsSession, dismissWindowsSessionOutcome, openWindowsSession, windowsSession } from '../windows-session'
import { showWhole } from '../scroll-ends'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import WindowsSessionConfirm from './WindowsSessionConfirm.vue'

const props = defineProps<{
  core: string
  phase: 'starting' | 'running' | 'disconnected' | 'window_here' | 'ended' | 'error'
}>()
const { t, te } = useI18n()
const view = windowsSession(props.core)
const asking = ref(false)
const note = ref<HTMLElement | null>(null)
const computer = computed(() => view.host ?? coreRow(props.core)?.host ?? props.core)

/** Logon errors whose advice for the RDP link holds for this connection too. */
const ADVISED = new Set(['rdp_auth_failed', 'rdp_certificate_changed', 'rdp_logon_held', 'rdp_logon_ended'])

const noteText = computed(() => {
  if (view.state === 'opening' && view.held) return t(`windowsSession.logonHeld.${view.held}`, { computer: computer.value })
  if (view.state === 'opening') return t('windowsSession.opening', { computer: computer.value })
  if (view.state === 'open') return t('windowsSession.openWaiting')
  return t('windowsSession.disconnected')
})

const outcomeText = computed(() => {
  const o = view.outcome
  if (!o) return ''
  // The RDP logon's codes are said as for the window's RDP link to a core, with its advice where it fits here.
  if (o.kind === 'error') {
    const advice = `cores.failed.advice.${o.error.code}`
    const text = coreErrorText(t, te, o.error)
    return ADVISED.has(o.error.code) && te(advice) ? `${text} ${t(advice)}` : text
  }
  const key = `windowsSession.closed.${o.reason}`
  return te(key) ? t(key) : t('windowsSession.closed.connection_ended')
})

// The outcome comes under the line that says what happened: in a small window at a large text size it starts at the lower
// edge of the tab, so the tab scrolls to it.
const outcomeEl = ref<HTMLElement | null>(null)
watch(outcomeText, (now) => now && void showWhole(() => outcomeEl.value))

/** A button of this line goes away with what it did: the keyboard moves to the bar's action, not to the page. */
function handOff(e: Event): void {
  const wrap = (e.currentTarget as HTMLElement | null)?.closest('[data-testid=display-view]')
  wrap?.querySelector<HTMLButtonElement>('[data-testid=display-bar] button')?.focus()
}
function close(e: Event): void {
  handOff(e)
  void closeWindowsSession(props.core)
}
function cancel(): void {
  note.value?.focus()
  void cancelWindowsSession(props.core)
}
function dismiss(e: Event): void {
  dismissWindowsSessionOutcome(props.core)
  handOff(e)
}

async function confirm(): Promise<void> {
  asking.value = false
  const opening = openWindowsSession(props.core)
  await nextTick()
  note.value?.focus()
  await opening
}
</script>

<template>
  <div
    v-if="phase === 'disconnected'"
    class="display-line"
    :data-tone="view.state === 'closed' || view.held ? 'warning' : 'neutral'"
    data-testid="display-disconnected"
    :data-windows-session="view.state"
    :data-logon-held="view.held ?? undefined"
  >
    <LoadingState v-if="view.state === 'opening'" :label="t('windowsSession.opening', { computer })" />
    <Icon v-else :name="view.state === 'open' ? 'monitor' : 'alert'" />
    <span ref="note" class="display-line-text" role="status" tabindex="-1" data-testid="windows-session-note">{{ noteText }}</span>
    <span class="display-line-end">
      <button v-if="view.state === 'closed'" type="button" class="btn btn-sm" data-testid="windows-session-open" @click="asking = true">
        <Icon name="monitor" />{{ t('windowsSession.open') }}
      </button>
      <button v-else-if="view.state === 'opening'" type="button" class="btn btn-sm" data-testid="windows-session-cancel" @click="cancel">
        {{ t('windowsSession.cancel') }}
      </button>
      <button v-else-if="view.state === 'open'" type="button" class="btn btn-sm" data-testid="windows-session-close" @click="close">
        <Icon name="x" />{{ t('windowsSession.close') }}
      </button>
    </span>
  </div>
  <div v-else-if="view.state === 'open' && phase !== 'ended'" class="display-line" data-tone="neutral" data-testid="windows-session-held">
    <Icon name="monitor" />
    <span class="display-line-text" role="status">{{ t('windowsSession.held', { computer }) }}</span>
    <span class="display-line-end">
      <button type="button" class="btn btn-sm" data-testid="windows-session-close" @click="close"><Icon name="x" />{{ t('windowsSession.close') }}</button>
    </span>
  </div>
  <div
    v-if="view.outcome && phase !== 'ended'"
    ref="outcomeEl"
    class="display-line"
    :data-tone="view.outcome.kind === 'error' ? 'danger' : 'neutral'"
    data-testid="windows-session-outcome"
    :data-kind="view.outcome.kind"
    :data-code="view.outcome.kind === 'error' ? view.outcome.error.code : view.outcome.reason"
  >
    <Icon :name="view.outcome.kind === 'error' ? 'alert' : 'info'" />
    <span class="display-line-text" :role="view.outcome.kind === 'error' ? 'alert' : 'status'" data-testid="windows-session-outcome-text">{{ outcomeText }}</span>
    <span class="display-line-end">
      <button
        v-tip="t('windowsSession.dismiss')"
        type="button"
        class="btn btn-sm btn-icon"
        :aria-label="t('windowsSession.dismiss')"
        data-testid="windows-session-dismiss"
        @click="dismiss"
      ><Icon name="x" /></button>
    </span>
  </div>
  <!-- Out of the tab's panel, for the reason given in KbView.vue. -->
  <Teleport to="body"><WindowsSessionConfirm v-if="asking" :core="core" @cancel="asking = false" @confirm="confirm()" /></Teleport>
</template>
