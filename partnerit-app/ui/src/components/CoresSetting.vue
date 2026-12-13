<script setup lang="ts">
// The PartnerIT cores in the settings: the list the window links from (`cores_list`, the event `cores-changed`), one
// row per core. A row says the core's name, how it is reached and where, marks the core in use, and for that core the
// state of its link in words and an icon (colour only repeats them). Its actions are plain buttons whose description
// is the row's name: "Use" for another core, "Remove…" for a registered one (the local core is found again at every
// start and cannot be removed), "Pair again…" for a WSS core whose certificate or key is no longer accepted. "Add a
// core…" opens the registration. Removing asks first (CoreRemoveConfirm.vue).
//
// Every row says the state of the window's link to its core (the window holds links to several cores at once), whether
// the window links it at every start or only when it is used, and the core's login when the window knows it (signed in
// as whom, through which core after a single sign-on, not signed in, in need of a new login). The row of the core in
// use also says its single sign-on while it runs or when it failed, and lists its agent CLIs: installed or not, logged
// in or not, and what to do on the core's computer when a launch would be refused.
//
// While a question of this setting is open the settings stay open under it but are not painted (`under`), as for the
// change of the work mode.
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, coresApi, type CoreRow } from '../api'
import { agentClis, cliAdvice, cliStateText, cliTone, readAgentClis } from '../agent-clis'
import { coreAddress, coreErrorText, coreLabel, coreLogin, cores, delegationShown, delegationText, delegationTone, linkReason, linkShort, linkTone, loginText, loginTone, transportText } from '../cores'
import type { CoreLinkState } from '../api'
import { ui } from '../panels'
import { app } from '../state'
import CoreAddDialog from './CoreAddDialog.vue'
import CoreRemoveConfirm from './CoreRemoveConfirm.vue'
import Icon, { type IconName } from './ui/Icon.vue'

const emit = defineEmits<{ under: [open: boolean] }>()
const { t, te } = useI18n()

const TRANSPORT_ICON: Record<CoreRow['transport'], IconName> = { local: 'monitor', wss: 'globe', ssh: 'terminal' }
const LINK_ICON: Record<string, IconName> = { success: 'check', neutral: 'refresh', warning: 'alert', danger: 'alert' }
const LOGIN_ICON: Record<string, IconName> = { signed_in: 'user', signed_out: 'user', needs_login: 'alert' }
const CLI_ICON: Record<string, IconName> = { success: 'check', warning: 'alert', neutral: 'question' }
/** The link failures a new pairing of a WSS core repairs. */
const REPAIR = ['untrusted_certificate', 'window_key_not_accepted']

const rows = computed(() => cores.view?.cores ?? [])
/** What an SSH core forwards to the jumphost, if anything: `agent`, `x11` or `both`. */
const forwards = (row: CoreRow): 'agent' | 'x11' | 'both' | null =>
  row.transport !== 'ssh' ? null : row.forward_agent && row.forward_x11 ? 'both' : row.forward_agent ? 'agent' : row.forward_x11 ? 'x11' : null
const link = computed(() => app.state?.core)
const activating = ref<string | null>(null)
const problem = ref<string | null>(null)
/** What the last action did, in words (a live status inside the dialog: an announcement would wait for it to close). */
const done = ref('')
const removing = ref<CoreRow | null>(null)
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
    heading.value?.scrollIntoView({ block: 'start' })
    heading.value?.focus()
  })
})

const rowId = (row: CoreRow) => `core-row-${row.id.replace(/[^A-Za-z0-9_-]/g, '_')}`
/** The state of the window's link to the row's core: the active core's from the application's state, which says it first. */
const rowLink = (row: CoreRow): CoreLinkState => (row.active && link.value ? link.value : (row.link ?? { state: 'none' }))
const failedOf = (row: CoreRow) => {
  const s = rowLink(row)
  return s.state === 'failed' ? s : null
}
const repairable = (row: CoreRow) => row.transport === 'wss' && REPAIR.includes(failedOf(row)?.code ?? '')
/** The single sign-on of the core in use, on its row: while it runs, when it failed, or when the login line does not
 *  already say through which core it signed in. */
const ssoOf = (row: CoreRow) => {
  const d = row.active ? delegationShown() : null
  if (!d) return null
  return d.state === 'signed_in' && coreLogin(row)?.through ? null : d
}
const SSO_ICON: Record<string, IconName> = { signing_in: 'refresh', signed_in: 'check', failed: 'alert' }

async function use(row: CoreRow): Promise<void> {
  if (activating.value) return
  problem.value = null
  done.value = ''
  activating.value = row.id
  try {
    await coresApi.activate(row.id)
    done.value = t('cores.list.switched', { name: coreLabel(t, row) })
  } catch (e) {
    problem.value = coreErrorText(t, te, asApiError(e))
  } finally {
    activating.value = null
  }
}

function openAdd(row?: CoreRow): void {
  adding.value = row ? { preset: { name: row.name ?? undefined, host: row.host, port: row.port, account: row.account, connectAtStart: row.connect_at_start } } : {}
  emit('under', true)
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
  await closed(document.querySelector<HTMLElement>(`#${id} [data-testid=core-remove-entry]`))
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
          <p class="core-row-meta">
            <span>{{ transportText(t, row) }}</span>
            <template v-if="coreAddress(row)"><span aria-hidden="true"> · </span><span class="core-literal" data-testid="core-row-address">{{ coreAddress(row) }}</span></template>
          </p>
          <p class="core-row-meta" data-testid="core-row-start" :data-connect-at-start="row.connect_at_start">
            {{ row.connect_at_start ? t('cores.list.atStart') : t('cores.list.whenUsed') }}
          </p>
          <p class="core-row-link" :data-tone="rowLink(row).state === 'none' ? 'neutral' : linkTone(rowLink(row))" data-testid="core-row-link" :data-state="rowLink(row).state">
            <Icon :name="rowLink(row).state === 'none' ? 'dot' : LINK_ICON[linkTone(rowLink(row))]" />
            <span>
              <span class="core-row-link-state">{{ linkShort(t, rowLink(row)) }}</span>
              <template v-if="failedOf(row) && !failedOf(row)!.reconnect">: {{ linkReason(t, te, failedOf(row)!.code) }}</template>
            </span>
          </p>
          <!-- A core over SSH that forwards the SSH agent or X11 says so, as a warning: both reach this computer from the
               jumphost. The entry is fixed when it is added (no command changes it yet). -->
          <p v-if="forwards(row)" class="core-row-link" data-tone="warning" data-testid="core-row-forwarding" :data-forwards="forwards(row)">
            <Icon name="alert" />
            <span>{{ t(`cores.list.forwards.${forwards(row)}`) }} {{ t('cores.list.forwardsFixed') }}</span>
          </p>
          <p v-if="coreLogin(row)" class="core-row-link" :data-tone="loginTone(coreLogin(row)!)" data-testid="core-row-login" :data-state="coreLogin(row)!.state">
            <Icon :name="LOGIN_ICON[coreLogin(row)!.state]" />
            <span>{{ loginText(t, coreLogin(row)!) }}</span>
          </p>
          <p v-if="ssoOf(row)" class="core-row-link" :data-tone="delegationTone(ssoOf(row)!)" data-testid="core-row-sso" :data-state="ssoOf(row)!.state" :data-code="ssoOf(row)!.code ?? undefined">
            <Icon :name="SSO_ICON[ssoOf(row)!.state]" />
            <span>{{ delegationText(t, te, ssoOf(row)!) }}</span>
          </p>
          <div v-if="row.active && clisShown" class="core-clis" data-testid="core-clis">
            <h4 :id="`${rowId(row)}-clis`" class="core-clis-title">{{ t('agent.cliList.title') }}</h4>
            <p v-if="agentClis.failed" class="core-row-meta" data-testid="core-clis-unread">{{ t('agent.cliList.unread') }}</p>
            <p v-else-if="!agentClis.list" class="core-row-meta">{{ t('agent.cliList.reading') }}</p>
            <ul v-else class="core-clis-list" :aria-labelledby="`${rowId(row)}-clis`">
              <li v-for="c in agentClis.list" :key="c.cli" class="core-cli" data-testid="core-cli" :data-cli="c.cli" :data-tone="cliTone(c)">
                <Icon :name="CLI_ICON[cliTone(c)]" />
                <span class="core-cli-text">
                  <span><span class="core-cli-name">{{ t(`agent.cli.${c.cli}`) }}</span>: {{ cliStateText(t, c) }}</span>
                  <span v-if="cliAdvice(t, c)" class="core-cli-advice">
                    {{ cliAdvice(t, c)!.before }} <code class="core-literal">{{ cliAdvice(t, c)!.literal }}</code>{{ cliAdvice(t, c)!.after }}
                  </span>
                </span>
              </li>
            </ul>
          </div>
        </div>
        <div class="core-row-actions">
          <button
            v-if="repairable(row)"
            type="button"
            class="btn btn-sm"
            aria-haspopup="dialog"
            :aria-describedby="`${rowId(row)}-name`"
            data-testid="core-repair"
            @click="openAdd(row)"
          >
            <Icon name="key" />{{ t('cores.list.repair') }}
          </button>
          <button
            v-if="!row.active"
            type="button"
            class="btn btn-sm"
            :aria-describedby="`${rowId(row)}-name`"
            :aria-disabled="activating !== null"
            data-testid="core-use"
            @click="use(row)"
          >
            <Icon name="play" />{{ activating === row.id ? t('cores.list.switching') : t('cores.list.use') }}
          </button>
          <button
            v-if="row.transport !== 'local'"
            type="button"
            class="btn btn-sm btn-quiet"
            aria-haspopup="dialog"
            :aria-describedby="`${rowId(row)}-name`"
            data-testid="core-remove-entry"
            @click="openRemove(row)"
          >
            <Icon name="x" />{{ t('cores.list.remove') }}
          </button>
        </div>
      </li>
    </ul>
    <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="cores-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
    <p class="setting-state" role="status" data-testid="cores-done">{{ done }}</p>
    <p v-if="rows.length > 1" class="field-hint">{{ t('cores.list.switchHint') }}</p>
    <div class="actions">
      <button ref="addButton" type="button" class="btn" aria-haspopup="dialog" data-testid="core-add" @click="openAdd()">
        <Icon name="plus" />{{ t('cores.list.add') }}
      </button>
    </div>
  </section>
  <CoreRemoveConfirm v-if="removing" :key="removing.id" :core="removing" @cancel="cancelRemove" @removed="removedCore" />
  <CoreAddDialog v-if="adding" :preset="adding.preset" @close="cancelAdd" @done="addDone" />
</template>
