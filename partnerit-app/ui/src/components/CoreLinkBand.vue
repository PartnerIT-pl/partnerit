<script setup lang="ts">
// The link to the core in use, as the workspace tells it (link.ts, src-tauri/src/core_link.rs). Two bands under the top
// bar, in the inline message pattern of ToolsFailed.vue (content-first-noise-reduction: what needs attention is an
// inline banner, not a dialog; rarely needed text is folded in <details>):
//   - the link is down and the window links it again by itself (`failed` with `reconnect`): the workspace stays, the
//     terminals and views keep their last picture (their tabs are marked), and the band counts down to the next try;
//     "Link now" ends the pause (`core_link_retry`). It is announced once, assertively (a network drop: the work in the
//     terminals does not reach the core), and the link's return politely, with a short notification;
//   - "While no window was attached": the steps the core refused because no person was there (`core-refused-steps`),
//     the count in the sentence and the list folded; "Got it" empties the core's list;
//   - X11 forwarding brought no display (`core-x11-notice`): a warning per core, naming the core when the window holds
//     links to several or it is not the one in use, with why in the words of the trust asked for (untrusted forwarding
//     needs the SECURITY extension of the X server); "Settings…" opens the list of cores, where the forwarding is
//     changed, and "Got it" puts the band away. It is announced politely once.
// When the page missed events of the core it reads its lists again (link.ts); the notification of the link's return
// says so. `Linked.resumed` is not shown on its own: whether the window session was resumed matters to the person only
// through what was missed, which `core-events-missed` already tells.
// Neither band takes the keyboard: the terminals keep it.
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { recentTime } from '../datetime'
import { asApiError, coresApi, type RefusedStep } from '../api'
import { activeCore, coreErrorText, coreLabel, coreTag } from '../cores'
import { dismissRefused, dismissX11, link, reconnecting, useNextTry } from '../link'
import { announce, notify, withdraw } from '../notify'
import { ui } from '../panels'
import { app } from '../state'
import { relayReasonText } from '../text'
import { focusActiveTerminal } from '../workspace'
import { vCard, vMore } from '../scroll-ends'
import SshLinkNotice from './SshLinkNotice.vue'
import Icon from './ui/Icon.vue'
import { isTabWindow } from '../window-kind'
import PlainText from './ui/PlainText.vue'

const { t, te } = useI18n()

const { retry, nextTry } = useNextTry(t)
/** The core in use, by name; this computer's core has none, so its texts say "this computer's core" instead. */
const coreName = computed(() => {
  const core = activeCore()
  return core && core.transport !== 'local' ? coreLabel(t, core) : null
})
/** `coreLink.<key>` naming the core in use, or its `Local` variant for this computer's core. */
const named = (key: string) => (coreName.value ? t(`coreLink.${key}`, { core: coreName.value }) : t(`coreLink.${key}Local`))

// The countdown to the next try has no live region: only its start and the link's return are announced.

const linking = ref(false)
const problem = ref<string | null>(null)
async function linkNow(): Promise<void> {
  if (linking.value) return
  problem.value = null
  linking.value = true
  try {
    await coresApi.retryLink()
  } catch (e) {
    problem.value = coreErrorText(t, te, asApiError(e))
  } finally {
    linking.value = false
  }
}

// ---- the link goes down and comes back
/** `link.missed` when the link went down; null while it is not down. */
let missedBefore: number | null = null
watch(
  () => app.state?.core,
  (s) => {
    if (reconnecting(s)) {
      if (missedBefore !== null) return
      missedBefore = link.missed
      problem.value = null
      withdraw('core-link-back')
      announce(named('down.announce'), 'assertive')
    } else if (s?.state === 'linked' && missedBefore !== null) {
      const base = missedBefore
      missedBefore = null
      // The window reads the missed events and the refused steps as the link comes up; they may arrive just after it.
      window.setTimeout(() => {
        notify({
          key: 'core-link-back',
          tone: 'info',
          icon: 'check',
          title: named('back.title'),
          text: t(link.missed > base ? 'coreLink.back.missed' : 'coreLink.back.kept'),
          timeout: 8000,
          testid: 'toast-core-link-back',
        })
      }, 400)
    } else if (s?.state !== 'linked') {
      // Taken over, or a failure no retry fixes: the workspace goes, and so does the wait for the link's return.
      missedBefore = null
    }
  },
  { immediate: true },
)

// ---- the refused steps
/** Seen: the band goes, and the keyboard, which was on its button, goes back to the terminal. */
function dismiss(): void {
  void dismissRefused()
  requestAnimationFrame(() => focusActiveTerminal())
}
// The refused steps and the forwarding are settled in the main window (its list of cores, its settings).
const steps = computed(() => (isTabWindow() ? [] : link.refused))
const KNOWN_KINDS = [
  'approval', 'ssh_password', 'su_password', 'host_key', 'rdp_password', 'rdp_entra', 'rdp_certificate', 'vnc_password', 'console_password',
  'web_origin', 'web_certificate', 'web_secret', 'web_auth', 'web_ask_user', 'web_host',
  // The opt-in local-browser mode: a call on a session whose browser runs on this computer, its files, its connections.
  'web_window_detached', 'web_files_local', 'relay_refused',
]
const kindText = (kind: string) => t(KNOWN_KINDS.includes(kind) ? `coreLink.away.kind.${kind}` : 'coreLink.away.kind.other')
/** Why a step of the local-browser mode was refused, in the person's words (the summary under it is the core's English). */
const whyText = (s: RefusedStep) =>
  te(`coreLink.away.why.${s.kind}`) ? t(`coreLink.away.why.${s.kind}`, { reason: relayReasonText(t, te, s.reason) }) : null
watch(
  () => steps.value.length,
  (n, before) => {
    if (n && !before) announce(t('coreLink.away.announce', { n }))
  },
  { immediate: true },
)

// ---- X11 forwarding without a display
const x11Notices = computed(() => (isTabWindow() ? [] : link.x11))
const x11Title = (core: string) => {
  const tag = coreTag(t, core)
  return tag ? t('cores.x11.noDisplayTitleNamed', { core: tag }) : t('cores.x11.noDisplayTitle')
}
watch(
  () => link.x11.map((n) => n.core).join(','),
  (now, before) => {
    const fresh = link.x11.find((n) => !(before ?? '').split(',').includes(n.core))
    if (fresh) announce(x11Title(fresh.core))
  },
  { immediate: true },
)
function x11Settings(): void {
  ui.settingsSection = 'cores'
  ui.settingsOpen = true
}
function x11Seen(core: string): void {
  dismissX11(core)
  requestAnimationFrame(() => focusActiveTerminal())
}
</script>

<template>
  <section
    v-if="retry"
    v-card
    class="message link-band"
    data-tone="warning"
    aria-labelledby="link-down-title"
    data-testid="core-link-down"
    :data-attempt="retry.attempt"
    :data-busy="linking"
  >
    <Icon name="refresh" />
    <div class="link-band-body">
      <div class="link-band-lead">
        <h2 id="link-down-title" class="link-band-title"><PlainText :text="named('down.title')" /></h2>
        {{ t('coreLink.down.kept') }}
        <span class="muted" data-testid="core-link-next">{{ nextTry }}</span>
      </div>
      <p v-if="problem" class="link-band-problem" data-testid="core-link-problem">{{ problem }}</p>
      <!-- A core over SSH: what ssh says meanwhile (a security key waiting for a touch). -->
      <SshLinkNotice plain />
    </div>
    <div class="link-band-actions">
      <button type="button" class="btn link-band-action" :aria-disabled="linking" data-testid="core-link-now" @click="linkNow()">
        <progress v-if="linking" class="spinner" aria-hidden="true"></progress>
        <Icon v-else name="refresh" />
        {{ t('coreLink.down.linkNow') }}
      </button>
    </div>
  </section>
  <section v-if="steps.length" v-card class="message link-band" data-tone="info" aria-labelledby="link-away-title" data-testid="core-refused-steps" :data-count="steps.length">
    <Icon name="info" />
    <div class="link-band-body">
      <div class="link-band-lead">
        <h2 id="link-away-title" class="link-band-title">{{ t('coreLink.away.title') }}</h2>
        {{ t('coreLink.away.text', { n: steps.length }) }}
      </div>
      <details class="link-band-details" data-testid="core-refused-list">
        <summary>{{ t('coreLink.away.show', { n: steps.length }) }}</summary>
        <ul v-more class="link-steps">
          <li v-for="(s, i) in steps" :key="i" class="link-step" data-testid="core-refused-step" :data-kind="s.kind">
            <span class="link-step-head">
              <time :datetime="new Date(s.at_ms).toISOString()">{{ recentTime(s.at_ms) }}</time>
              <strong>{{ kindText(s.kind) }}</strong>
              <span v-if="s.session" class="muted">{{ t('coreLink.away.session', { session: s.session }) }}</span>
            </span>
            <span v-if="whyText(s)" class="link-step-why" data-testid="core-refused-why">{{ whyText(s) }}</span>
            <code class="link-step-summary">{{ s.summary }}</code>
          </li>
        </ul>
      </details>
    </div>
    <div class="link-band-actions">
      <button type="button" class="btn link-band-action" data-testid="core-refused-dismiss" @click="dismiss()">
        <Icon name="check" />{{ t('coreLink.away.dismiss') }}
      </button>
    </div>
  </section>
  <section
    v-for="n in x11Notices"
    v-card
    :key="n.core"
    class="message link-band"
    data-tone="warning"
    :aria-labelledby="`link-x11-title-${n.core}`"
    data-testid="core-x11-notice"
    :data-core="n.core"
    :data-trust="n.trust"
  >
    <Icon name="alert" />
    <div class="link-band-body">
      <div class="link-band-lead">
        <h2 :id="`link-x11-title-${n.core}`" class="link-band-title"><PlainText :text="x11Title(n.core)" /></h2>
        {{ t(n.trust === 'trusted' ? 'cores.x11.noDisplayTrusted' : 'cores.x11.noDisplayUntrusted') }}
      </div>
    </div>
    <div class="link-band-actions">
      <button type="button" class="btn link-band-action" aria-haspopup="dialog" data-testid="core-x11-settings" @click="x11Settings()">
        <Icon name="sliders" />{{ t('cores.x11.settings') }}
      </button>
      <button type="button" class="btn link-band-action" data-testid="core-x11-dismiss" @click="x11Seen(n.core)">
        <Icon name="check" />{{ t('coreLink.away.dismiss') }}
      </button>
    </div>
  </section>
</template>
