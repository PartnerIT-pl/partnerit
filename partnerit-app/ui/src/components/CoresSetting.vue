<script setup lang="ts">
// The PartnerIT cores in the settings: the list the window links from (`cores_list`, the event `cores-changed`), one
// row per core. A row says first what is true of the core now: its name, whether it is the core in use, the state of the
// window's link to it in words and an icon (colour only repeats them), how it is reached and where. Beside that stand
// one action, "Use" for another core (its tooltip says what it does), and the menu of the row (ui/RowMenu.vue) with what
// is done rarely: "Forwarding…" for an SSH core (CoreForwardingDialog.vue), then, set apart, "Remove…" for a registered
// core (the local core is found again at every start and cannot be removed) and "End all and stop…" for a core the
// window is linked to (CoreStopConfirm.vue). Removing and stopping ask first. "Add a core…" opens the registration.
//
// What repairs a core stands under the state it repairs, not in the menu: "Try again" for a core that stopped
// (`core_link_retry`), "Pair again…" for a WSS core whose certificate or key is no longer accepted, "Link again now"
// after a changed forwarding. Pairing again is not offered for a core that is linked: it ends the link first.
//
// Always in view as well: the core's login when the window knows it, a single sign-on while it runs or when it failed, a
// forwarding that gives the jumphost something of this computer (the SSH agent, trusted X11), and X11 that brought no
// display. What is looked up is closed under the row and named after its content: whether the window links the core at
// every start, where its web pages open, a forwarding without risk, and the agent CLIs of the core in use: installed or
// not, logged in or not, and what to do on the core's computer when a launch would be refused.
//
// Whether the window links a registered core at every start is a switch (forms/switch: a native checkbox with the
// `switch` attribute, `role="switch"` where the WebView does not know it), applied at once and kept
// (`core_set_connect_at_start`); it takes effect at the window's next start, which the hint under it says. The local core
// is linked at every start by the window itself: its row says so, without a switch. The switch of the opt-in
// local-browser mode (`core_set_web_local`, same pattern) says what it means and its price: smoother for the person, but
// agents can use such a page only while this window is linked to the core. The local core has no such switch: its
// browser runs on this computer anyway.
//
// Two entries that lead to one core say so, with the way out under it (core-twins.ts), and after a logout that did not reach
// every core the ones still logged in are marked, with the logout to try again (logout-left.ts).
//
// While a question of this setting is open the settings stay open under it but are not painted (`under`), as for the
// change of the work mode.
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, coresApi, type CoreRow, type EndAllAndStopResult, type SetForwardingResult } from '../api'
import { agentClis, cliAdvice, cliRefusal, cliStateParts, cliTone, readAgentClis } from '../agent-clis'
import { coreAddress, coreErrorText, coreLabel, coreLogin, namedText, cores, delegationOf, delegationText, delegationTone, linkReasonOf, linkShort, linkTone, loginText, loginTone, revokedCopyText, transportText } from '../cores'
import type { CoreLinkState } from '../api'
import { twinActions, twinsOf } from '../core-twins'
import { logoutAgain, stillLoggedIn, tryLogoutAgain } from '../logout-again'
import { ui } from '../panels'
import { showPart } from '../scroll-ends'
import { app } from '../state'
import CoreAddDialog from './CoreAddDialog.vue'
import CoreForwardingDialog from './CoreForwardingDialog.vue'
import CoreRemoveConfirm from './CoreRemoveConfirm.vue'
import CoreStopConfirm from './CoreStopConfirm.vue'
import CodeText from './ui/CodeText.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import RowMenu, { type RowAction } from './ui/RowMenu.vue'
import PlainText from './ui/PlainText.vue'

const emit = defineEmits<{ under: [open: boolean] }>()
const { t, te } = useI18n()

const TRANSPORT_ICON: Record<CoreRow['transport'], IconName> = { local: 'monitor', wss: 'globe', ssh: 'terminal', rdp: 'appWindow' }
const LINK_ICON: Record<string, IconName> = { success: 'check', neutral: 'refresh', warning: 'alert', danger: 'alert' }
const LOGIN_ICON: Record<string, IconName> = { signed_in: 'user', signed_out: 'user', needs_login: 'alert' }
const CLI_ICON: Record<string, IconName> = { success: 'check', warning: 'alert', neutral: 'question' }
/** The link failures a new pairing of a WSS core repairs. */
const REPAIR = ['untrusted_certificate', 'window_key_not_accepted']

const rows = computed(() => cores.view?.cores ?? [])
/** What an SSH core forwards to the jumphost: `none`, `agent`, `x11` or `both`. */
const forwards = (row: CoreRow): 'none' | 'agent' | 'x11' | 'both' =>
  row.forward_agent && row.forward_x11 ? 'both' : row.forward_agent ? 'agent' : row.forward_x11 ? 'x11' : 'none'
const forwardsKey = (row: CoreRow) => `cores.list.forwards.${forwards(row)}${row.forward_x11 && row.x11_trusted ? 'Trusted' : ''}`
/** A forwarding that gives the jumphost something of this computer: the SSH agent, or trusted X11. */
const forwardsRisk = (row: CoreRow) => Boolean(row.forward_agent || (row.forward_x11 && row.x11_trusted))
/** X11 on the link that is up: `forwarded` or `no_display`; null without a link or without X11. */
const x11Of = (row: CoreRow) => {
  const s = rowLink(row)
  return s.state === 'linked' && row.forward_x11 ? (s.x11 ?? null) : null
}
const link = computed(() => app.state?.core)
const activating = ref<string | null>(null)
const problem = ref<string | null>(null)
/** What the last action did, in words (a live status inside the dialog: an announcement would wait for it to close). */
const done = ref('')
const removing = ref<CoreRow | null>(null)
const stopping = ref<CoreRow | null>(null)
/** The core whose "link at every start" is being kept, by id; the core whose stopped link is being linked again. */
const savingStart = ref<string | null>(null)
/** The core whose local-browser switch is being kept, by id. */
const savingWebLocal = ref<string | null>(null)
const retrying = ref<string | null>(null)
const forwarding = ref<CoreRow | null>(null)
/** The cores whose forwarding changed while the window held a link to them, by id, with the link they had then: that
 *  link keeps the old settings. Each one is forgotten when its core is linked again. */
const relink = ref<Record<string, string>>({})
const relinking = ref<string | null>(null)
const adding = ref<null | { preset?: { name?: string; host?: string; port?: number; account?: string; behindProxy?: boolean; connectAtStart?: boolean } }>(null)
const heading = ref<HTMLElement | null>(null)
const list = ref<HTMLElement | null>(null)
const addButton = ref<HTMLButtonElement | null>(null)

// The agent CLIs of the core in use, where agents can be started (the workspace), read again whenever its link comes up
// (another core, a link back).
const clisShown = computed(() => link.value?.state === 'linked' && app.state?.screen === 'workspace')
watch(
  () => (clisShown.value && link.value?.state === 'linked' ? `${app.state?.active_core}:${link.value.instance}` : null),
  (key) => {
    if (key) void readAgentClis()
  },
  { immediate: true },
)

onMounted(async () => {
  // Opened from the core indicator of the status bar: the keyboard starts at this setting.
  if (ui.settingsSection !== 'cores') return
  ui.settingsSection = null
  await nextTick()
  // After the dialog has opened and given the keyboard to its own first control.
  requestAnimationFrame(() => {
    if (heading.value) showPart(heading.value)
    heading.value?.focus({ preventScroll: true })
  })
})

const rowId = (row: CoreRow) => `core-row-${row.id.replace(/[^A-Za-z0-9_-]/g, '_')}`
/** The state of the window's link to the row's core: the active core's from the application's state, which says it first. */
const rowLink = (row: CoreRow): CoreLinkState => (row.active && link.value ? link.value : (row.link ?? { state: 'none' }))
/** The link the row's core has: `linked` with its instance, else the state. */
const linkMark = (row: CoreRow) => {
  const s = rowLink(row)
  return s.state === 'linked' ? `linked:${s.instance}:${s.key_changes}` : s.state
}
// A core linked again (another link than the one it had when its forwarding changed) has the new forwarding.
watch(
  () => rows.value.map((r) => [r.id, linkMark(r)] as const),
  (now) => {
    for (const [id, mark] of now) if (relink.value[id] && relink.value[id] !== mark && mark.startsWith('linked')) delete relink.value[id]
  },
)

const failedOf = (row: CoreRow) => {
  const s = rowLink(row)
  return s.state === 'failed' ? s : null
}
/** The window is linked to the row's core now, so it may end everything there and stop it. */
const stoppable = (row: CoreRow) => rowLink(row).state === 'linked'
/** The row's menu: the rare actions its core has now, what can do harm last and apart. */
function actionsOf(row: CoreRow): RowAction[] {
  const actions: RowAction[] = []
  if (row.transport === 'ssh') actions.push({ label: t('cores.forwarding.entry'), icon: 'sliders', testid: 'core-forwarding-entry', dialog: true, run: () => openForwarding(row) })
  const harmful: RowAction[] = []
  if (row.transport !== 'local') harmful.push({ label: t('cores.list.remove'), icon: 'x', testid: 'core-remove-entry', dialog: true, run: () => openRemove(row) })
  if (stoppable(row)) harmful.push({ label: t('cores.stop.entry'), icon: 'power', testid: 'core-stop-entry', dialog: true, run: () => openStop(row) })
  if (actions.length && harmful[0]) harmful[0].apart = true
  return [...actions, ...harmful]
}
/** What the closed part of the row holds, as its label names it. */
const detailsLabel = (row: CoreRow) => t(`cores.list.details.${row.transport === 'local' ? 'local' : 'remote'}${row.active && clisShown.value ? 'Clis' : ''}`)
const useTip = (row: CoreRow) => t(rowLink(row).state === 'linked' ? 'cores.list.useTip' : 'cores.list.useTipLink')
/** The button of the row's menu, where the keyboard goes back after a question the menu opened. */
const menuButton = (id: string) => document.querySelector<HTMLElement>(`#${id} [data-testid=core-row-menu]`)
/** The window does not link the row's core again by itself, and "Try again" is enough: the core stopped, or it dropped the
 *  window's key (as when another entry of the same core was removed) and pairs again without a code (a web core needs one). */
const stopped = (row: CoreRow) => failedOf(row)?.code === 'core_link_stopped' || (row.transport !== 'wss' && failedOf(row)?.code === 'window_key_not_accepted')
const repairable = (row: CoreRow) => row.transport === 'wss' && REPAIR.includes(failedOf(row)?.code ?? '')
/** The single sign-on of the row's core: while it runs, when it failed, or when the login line does not already say
 *  through which core it signed in. */
const ssoOf = (row: CoreRow) => {
  const d = delegationOf(row.id)
  if (!d) return null
  return d.state === 'signed_in' && coreLogin(row)?.through ? null : d
}
const SSO_ICON: Record<string, IconName> = { signing_in: 'refresh', signed_in: 'check', failed: 'alert' }

/** The other entries that lead to the row's core, and what can be done about them here (core-twins.ts). */
const twins = (row: CoreRow) => twinsOf(rows.value, row)
const twinOffer = (row: CoreRow) => twinActions(row, twins(row), ssoOf(row)?.state === 'failed' && ssoOf(row)?.code === 'sso_device_of_another_core')
/** The last logout did not reach the row's core. */
const left = (row: CoreRow) => stillLoggedIn.value.some((r) => r.id === row.id)
async function logOutThere(): Promise<void> {
  if (logoutAgain.busy) return
  problem.value = null
  done.value = ''
  if (await tryLogoutAgain()) done.value = t('login.left.done')
  else if (logoutAgain.error) problem.value = coreErrorText(t, te, asApiError(logoutAgain.error))
  else problem.value = t(`login.left.failed.${stillLoggedIn.value.length === 1 ? 'one' : 'many'}`, { names: stillLoggedIn.value.map((r) => coreLabel(t, r)).join(', ') })
}

async function use(row: CoreRow): Promise<void> {
  if (activating.value) return
  problem.value = null
  done.value = ''
  activating.value = row.id
  try {
    await coresApi.activate(row.id)
    done.value = namedText(t, 'cores.list.switched', row, 'name')
  } catch (e) {
    problem.value = coreErrorText(t, te, asApiError(e))
  } finally {
    activating.value = null
  }
}

function openAdd(row?: CoreRow): void {
  adding.value = row ? { preset: { name: row.name ?? undefined, host: row.host, port: row.port, account: row.account, behindProxy: row.behind_proxy, connectAtStart: row.connect_at_start } } : {}
  emit('under', true)
}

function openForwarding(row: CoreRow): void {
  forwarding.value = row
  emit('under', true)
}

async function forwardingSaved(result: SetForwardingResult): Promise<void> {
  const row = forwarding.value!
  forwarding.value = null
  cores.view = result.view
  const now = result.view.cores.find((c) => c.id === row.id) ?? row
  if (result.linked) relink.value[row.id] = linkMark(now)
  done.value = t(result.linked ? 'cores.forwarding.savedLinked' : 'cores.forwarding.saved', { name: coreLabel(t, row) })
  // "Link again now" is drawn by this change: it is looked up once it is there.
  await nextTick()
  await closed(result.linked ? document.querySelector<HTMLElement>(`#${rowId(row)} [data-testid=core-relink]`) : menuButton(rowId(row)))
}

async function cancelForwarding(): Promise<void> {
  const id = forwarding.value ? rowId(forwarding.value) : ''
  forwarding.value = null
  await closed(menuButton(id))
}

/** Links the core again now, so the changed forwarding applies. */
async function linkAgain(row: CoreRow): Promise<void> {
  if (relinking.value) return
  problem.value = null
  done.value = ''
  relinking.value = row.id
  try {
    await coresApi.retryLink(row.id)
    delete relink.value[row.id]
    done.value = t('cores.forwarding.relinked', { name: coreLabel(t, row) })
  } catch (e) {
    problem.value = coreErrorText(t, te, asApiError(e))
  } finally {
    relinking.value = null
  }
}

/** Keeps whether the window links the core at every start; the switch goes back when the window refuses. */
async function setAtStart(row: CoreRow, e: Event): Promise<void> {
  const box = e.target as HTMLInputElement
  const want = box.checked
  if (savingStart.value) {
    box.checked = !want
    return
  }
  problem.value = null
  done.value = ''
  savingStart.value = row.id
  try {
    cores.view = await coresApi.setConnectAtStart(row.id, want)
    done.value = t(want ? 'cores.list.atStartSaved' : 'cores.list.whenUsedSaved', { name: coreLabel(t, row) })
  } catch (err) {
    box.checked = !want
    problem.value = coreErrorText(t, te, asApiError(err))
  } finally {
    savingStart.value = null
  }
}

/** Keeps whether the core's web pages open in a browser on this computer; the switch goes back when the window refuses. */
async function setWebLocal(row: CoreRow, e: Event): Promise<void> {
  const box = e.target as HTMLInputElement
  const want = box.checked
  if (savingWebLocal.value) {
    box.checked = !want
    return
  }
  problem.value = null
  done.value = ''
  savingWebLocal.value = row.id
  try {
    cores.view = await coresApi.setWebLocal(row.id, want)
    done.value = t(want ? 'cores.list.webLocal.onSaved' : 'cores.list.webLocal.offSaved', { name: coreLabel(t, row) })
  } catch (err) {
    box.checked = !want
    problem.value = coreErrorText(t, te, asApiError(err))
  } finally {
    savingWebLocal.value = null
  }
}

/** Links a core that stopped again (`core_link_retry`): where linking starts the core, it is started. */
async function retryStopped(row: CoreRow): Promise<void> {
  if (retrying.value) return
  problem.value = null
  done.value = ''
  retrying.value = row.id
  try {
    await coresApi.retryLink(row.id)
  } catch (e) {
    problem.value = coreErrorText(t, te, asApiError(e))
  } finally {
    retrying.value = null
  }
}

function openStop(row: CoreRow): void {
  stopping.value = row
  emit('under', true)
}

/** What "end all and stop" ended, in words: "agents: 1, SSH sessions: 2"; the kinds with none are left out. */
function endedText(result: EndAllAndStopResult): string {
  const KINDS = ['agents', 'ssh', 'rdp', 'vnc', 'web', 'console', 'display', 'programs', 'holds'] as const
  return KINDS.filter((k) => (result.ended[k] ?? 0) > 0)
    .map((k) => t(`cores.stop.count.${k}`, { n: result.ended[k] }))
    .join(', ')
}

async function stoppedCore(result: EndAllAndStopResult): Promise<void> {
  const row = stopping.value!
  stopping.value = null
  const list = endedText(result)
  done.value = list ? namedText(t, 'cores.stop.done', row, 'name', { ended: list }) : namedText(t, 'cores.stop.doneNothing', row, 'name')
  // The row says the core stopped once the window hears it; its "Try again" then takes the keyboard.
  await closed(null)
  await nextTick()
  document.querySelector<HTMLElement>(`#${rowId(row)} [data-testid=core-row-retry]`)?.focus()
}

async function cancelStop(): Promise<void> {
  const id = stopping.value ? rowId(stopping.value) : ''
  stopping.value = null
  await closed(menuButton(id))
}

function openRemove(row: CoreRow): void {
  removing.value = row
  emit('under', true)
}

/** A question closed: the settings are painted again, and the keyboard goes to where it makes sense. */
async function closed(focus: HTMLElement | null | undefined): Promise<void> {
  emit('under', false)
  await nextTick()
  ;(focus && focus.isConnected ? focus : addButton.value)?.focus()
}

async function removedCore(revoked: boolean): Promise<void> {
  const row = removing.value!
  removing.value = null
  done.value = revoked ? t('cores.list.removed', { name: coreLabel(t, row) }) : t('cores.list.removedKept', { name: coreLabel(t, row) })
  await closed(list.value?.querySelector<HTMLElement>('[data-testid=core-row] button'))
}

async function cancelRemove(): Promise<void> {
  const id = removing.value ? rowId(removing.value) : ''
  removing.value = null
  await closed(menuButton(id))
}

async function addDone(): Promise<void> {
  adding.value = null
  done.value = t('cores.list.added')
  await closed(addButton.value)
}

async function cancelAdd(): Promise<void> {
  adding.value = null
  await closed(addButton.value)
}
</script>

<template>
  <section class="setting" data-testid="cores-setting" aria-labelledby="cores-legend">
    <h3 id="cores-legend" ref="heading" class="setting-legend" tabindex="-1">{{ t('cores.list.legend') }}</h3>
    <p class="field-hint">{{ t('cores.list.hint') }}</p>
    <p v-if="!cores.view" class="message" data-tone="warning" data-testid="cores-unread"><Icon name="alert" /><span>{{ t('cores.list.unread') }}</span></p>
    <ul v-else ref="list" class="core-list" data-testid="core-list">
      <li
        v-for="row in rows"
        :id="rowId(row)"
        :key="row.id"
        class="core-row"
        data-testid="core-row"
        :data-core="row.id"
        :data-transport="row.transport"
        :data-active="row.active"
      >
        <Icon :name="TRANSPORT_ICON[row.transport]" />
        <div class="core-row-text">
          <p class="core-row-name">
            <span :id="`${rowId(row)}-name`" data-testid="core-row-name">{{ coreLabel(t, row) }}</span>
            <span v-if="row.active" class="badge" data-testid="core-in-use">{{ t('cores.list.inUse') }}</span>
          </p>
          <p class="core-row-link" :data-tone="rowLink(row).state === 'none' ? 'neutral' : linkTone(rowLink(row))" data-testid="core-row-link" :data-state="rowLink(row).state">
            <Icon :name="rowLink(row).state === 'none' ? 'dot' : LINK_ICON[linkTone(rowLink(row))]" />
            <span>
              <span class="core-row-link-state">{{ linkShort(t, rowLink(row)) }}</span>
              <template v-if="failedOf(row) && !failedOf(row)!.reconnect">: {{ linkReasonOf(t, te, failedOf(row)!, row.transport) }}</template>
            </span>
          </p>
          <!-- What repairs the state above it. -->
          <div v-if="repairable(row) || stopped(row)" class="core-row-cure">
            <button v-if="repairable(row)" type="button" class="btn btn-sm" aria-haspopup="dialog" :aria-describedby="`${rowId(row)}-name`" data-testid="core-repair" @click="openAdd(row)">
              <Icon name="key" />{{ t('cores.list.repair') }}
            </button>
            <button v-if="stopped(row)" type="button" class="btn btn-sm" :aria-describedby="`${rowId(row)}-name`" :aria-disabled="retrying !== null" data-testid="core-row-retry" @click="retryStopped(row)">
              <Icon name="refresh" />{{ retrying === row.id ? t('cores.failed.retrying') : t('cores.failed.retry') }}
            </button>
          </div>
          <p class="core-row-meta">
            <span>{{ transportText(t, row) }}</span>
            <template v-if="coreAddress(row)"><span aria-hidden="true"> · </span><span class="core-literal" data-testid="core-row-address">{{ coreAddress(row) }}</span></template>
          </p>
          <!-- What gives the jumphost something of this computer stays in view; another forwarding is in the closed part. -->
          <p v-if="row.transport === 'ssh' && forwardsRisk(row)" class="core-row-link" data-tone="warning" data-testid="core-row-forwarding" :data-forwards="forwards(row)" :data-x11-trusted="row.forward_x11 ? Boolean(row.x11_trusted) : undefined">
            <Icon name="alert" />
            <span>{{ t(forwardsKey(row)) }}</span>
          </p>
          <p v-if="x11Of(row) === 'no_display'" class="core-row-link" data-tone="warning" data-testid="core-row-x11" data-x11="no_display">
            <Icon name="alert" />
            <span>{{ t(row.x11_trusted ? 'cores.x11.noDisplayTrusted' : 'cores.x11.noDisplayUntrusted') }}</span>
          </p>
          <div v-if="relink[row.id]" class="core-row-cure" data-testid="core-row-relink">
            <p class="core-row-link" data-tone="info"><Icon name="info" /><span>{{ t('cores.forwarding.nextLink') }}</span></p>
            <button type="button" class="btn btn-sm" :aria-describedby="`${rowId(row)}-name`" :aria-disabled="relinking !== null" data-testid="core-relink" @click="linkAgain(row)">
              <Icon name="refresh" />{{ relinking === row.id ? t('cores.forwarding.relinking') : t('cores.forwarding.relink') }}
            </button>
          </div>
          <!-- After a logout that did not reach this core: its login is not what the person expects. -->
          <template v-if="left(row)">
            <p class="core-row-link" data-tone="warning" data-testid="core-row-left"><Icon name="alert" /><span>{{ t('login.left.row') }}</span></p>
            <div class="core-row-cure">
              <button type="button" class="btn btn-sm" :aria-describedby="`${rowId(row)}-name`" :aria-disabled="logoutAgain.busy" data-testid="core-logout-again" @click="logOutThere()">
                <Icon name="logOut" />{{ t(logoutAgain.busy ? 'login.left.busy' : 'login.left.again') }}
              </button>
            </div>
          </template>
          <p v-else-if="coreLogin(row)" class="core-row-link" :data-tone="loginTone(coreLogin(row)!)" data-testid="core-row-login" :data-state="coreLogin(row)!.state">
            <Icon :name="LOGIN_ICON[coreLogin(row)!.state]" />
            <span>{{ loginText(t, coreLogin(row)!) }}</span>
          </p>
          <p v-if="revokedCopyText(t, coreLogin(row))" class="core-row-link" data-tone="warning" data-testid="core-row-revoked-copy" :data-why="coreLogin(row)!.revoked_copy">
            <Icon name="alert" />
            <span>{{ revokedCopyText(t, coreLogin(row)) }}</span>
          </p>
          <p v-if="ssoOf(row)" class="core-row-link" :data-tone="delegationTone(ssoOf(row)!)" data-testid="core-row-sso" :data-state="ssoOf(row)!.state" :data-code="ssoOf(row)!.code ?? undefined">
            <Icon :name="SSO_ICON[ssoOf(row)!.state]" />
            <span>{{ delegationText(t, te, ssoOf(row)!) }}</span>
          </p>
          <!-- Another entry leads to the same core: use that one, or take this one off the list. -->
          <template v-if="twins(row).length">
            <p class="core-row-link" data-tone="info" data-testid="core-row-twin" :data-twin="twins(row)[0].id"><Icon name="info" /><span>{{ t('cores.twin.same', { names: twins(row).map((r) => coreLabel(t, r)).join(', ') }) }}</span></p>
            <div v-if="twinOffer(row).use || twinOffer(row).remove" class="core-row-cure">
              <button v-if="twinOffer(row).use" type="button" class="btn btn-sm" :aria-disabled="activating !== null" data-testid="core-twin-use" @click="use(twinOffer(row).use!)">
                <Icon name="play" />{{ namedText(t, 'cores.twin.use', twinOffer(row).use, 'name') }}
              </button>
              <button v-if="twinOffer(row).remove" type="button" class="btn btn-sm" aria-haspopup="dialog" :aria-describedby="`${rowId(row)}-name`" data-testid="core-twin-remove" @click="openRemove(row)">
                <Icon name="x" />{{ t('cores.twin.remove') }}
              </button>
            </div>
          </template>
          <details class="core-row-details" data-testid="core-row-details">
            <summary :aria-describedby="`${rowId(row)}-name`">{{ detailsLabel(row) }}</summary>
            <div class="core-row-details-body">
              <!-- The local core is linked at every start by the window itself; a registered core has a switch. -->
              <p v-if="row.transport === 'local'" class="core-row-meta" data-testid="core-row-start" :data-connect-at-start="row.connect_at_start">
                {{ t('cores.list.atStart') }}
              </p>
              <div v-else class="core-row-option" data-testid="core-row-start" :data-connect-at-start="row.connect_at_start">
                <label class="choice core-row-start">
                  <input
                    type="checkbox"
                    switch
                    role="switch"
                    :checked="row.connect_at_start"
                    :aria-describedby="`${rowId(row)}-name ${rowId(row)}-at-start-hint`"
                    :aria-disabled="savingStart === row.id || undefined"
                    data-testid="core-at-start"
                    @change="setAtStart(row, $event)"
                  />
                  <span>{{ t('cores.list.atStartSwitch') }}</span>
                </label>
                <p :id="`${rowId(row)}-at-start-hint`" class="core-row-option-hint">{{ t('cores.list.atStartHint') }}</p>
              </div>
              <!-- The opt-in local-browser mode: what it means and its price, under the switch that turns it on. -->
              <div v-if="row.transport !== 'local'" class="core-row-option" data-testid="core-row-web-local" :data-web-local="row.web_local">
                <label class="choice core-row-start">
                  <input
                    type="checkbox"
                    switch
                    role="switch"
                    :checked="row.web_local"
                    :aria-describedby="`${rowId(row)}-name ${rowId(row)}-web-local-what`"
                    :aria-disabled="savingWebLocal === row.id || undefined"
                    data-testid="core-web-local"
                    @change="setWebLocal(row, $event)"
                  />
                  <span>{{ t('cores.list.webLocal.switch') }}</span>
                </label>
                <p :id="`${rowId(row)}-web-local-what`" class="core-row-option-hint">
                  {{ t('cores.list.webLocal.what') }} {{ t('cores.list.webLocal.tradeoff') }}
                </p>
              </div>
              <p v-if="row.transport === 'ssh' && !forwardsRisk(row)" class="core-row-link" data-tone="neutral" data-testid="core-row-forwarding" :data-forwards="forwards(row)" :data-x11-trusted="row.forward_x11 ? false : undefined">
                <Icon name="dot" />
                <span>{{ t(forwardsKey(row)) }}</span>
              </p>
              <p v-if="x11Of(row) === 'forwarded'" class="core-row-link" data-tone="success" data-testid="core-row-x11" data-x11="forwarded">
                <Icon name="check" />
                <span>{{ t('cores.x11.forwarded') }}</span>
              </p>
              <div v-if="row.active && clisShown" class="core-clis" data-testid="core-clis">
                <h4 :id="`${rowId(row)}-clis`" class="core-clis-title">{{ t('agent.cliList.title') }}</h4>
                <p v-if="agentClis.failed" class="core-row-meta" data-testid="core-clis-unread">{{ t('agent.cliList.unread') }}</p>
                <p v-else-if="!agentClis.list" class="core-row-meta">{{ t('agent.cliList.reading') }}</p>
                <ul v-else class="core-clis-list" :aria-labelledby="`${rowId(row)}-clis`">
                  <li v-for="c in agentClis.list" :key="c.cli" class="core-cli" data-testid="core-cli" :data-cli="c.cli" :data-tone="cliTone(c)">
                    <Icon :name="CLI_ICON[cliTone(c)]" />
                    <span class="core-cli-text">
                      <span><span class="core-cli-name">{{ t(`agent.cli.${c.cli}`) }}</span>: <CodeText :parts="cliStateParts(t, c)" /></span>
                      <span v-if="c.unavailable" class="core-cli-advice">{{ cliRefusal(t, c)!.text }} <CodeText :parts="cliRefusal(t, c)!.fix" /></span>
                      <span v-else-if="cliAdvice(t, c)" class="core-cli-advice"><CodeText :parts="cliAdvice(t, c)!" /></span>
                    </span>
                  </li>
                </ul>
              </div>
            </div>
          </details>
        </div>
        <div class="core-row-actions">
          <button
            v-if="!row.active"
            v-tip="useTip(row)"
            type="button"
            class="btn btn-sm"
            :aria-labelledby="`${rowId(row)}-use ${rowId(row)}-name`"
            :aria-disabled="activating !== null"
            data-testid="core-use"
            @click="use(row)"
          >
            <Icon name="play" /><span :id="`${rowId(row)}-use`">{{ activating === row.id ? t('cores.list.switching') : t('cores.list.use') }}</span>
          </button>
          <RowMenu v-if="actionsOf(row).length" :of="coreLabel(t, row)" :actions="actionsOf(row)" testid="core-row-menu" />
        </div>
      </li>
    </ul>
    <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="cores-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
    <p class="setting-state" role="status" data-testid="cores-done"><PlainText :text="done" /></p>
    <div class="actions">
      <button ref="addButton" type="button" class="btn" aria-haspopup="dialog" data-testid="core-add" @click="openAdd()">
        <Icon name="plus" />{{ t('cores.list.add') }}
      </button>
    </div>
  </section>
  <CoreForwardingDialog v-if="forwarding" :key="forwarding.id" :core="forwarding" @cancel="cancelForwarding" @saved="forwardingSaved" />
  <CoreStopConfirm v-if="stopping" :key="stopping.id" :core="stopping" @cancel="cancelStop" @stopped="stoppedCore" />
  <CoreRemoveConfirm v-if="removing" :key="removing.id" :core="removing" :twins="twins(removing)" @cancel="cancelRemove" @removed="removedCore" />
  <CoreAddDialog v-if="adding" :preset="adding.preset" @close="cancelAdd" @done="addDone" />
</template>
