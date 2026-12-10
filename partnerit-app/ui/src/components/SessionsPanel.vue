<script setup lang="ts">
// The sessions panel (the counterpart of the owner's `ai-sesje` mod): every remote session of the window with the
// agent that holds it and what it is doing, the background jobs, and the actions per session; and the agents of this
// window. Summaries only: no command output is in the data.
//
// Rows are keyed by kind and name (an SSH and an RDP session may share a name), and each kind calls its own commands:
//   - SSH: Watch (a read-only terminal tab), Audit, Pause agents / Hand back, Disconnect;
//   - RDP: View desktop (a desktop tab), Audit, Take control / Give back control, Hand to an agent (the lease goes to
//     one of the window's agents, also from another conversation: the click is the consent the original's takeover
//     asked for), Disconnect. Disconnect asks first, for both kinds.
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type AgentView, type SessionRow } from '../api'
import { withKeys } from '../keyboard'
import { announce } from '../notify'
import { closeSide, showView } from '../panels'
import { services } from '../services'
import { errorText, formatTime } from '../text'
import { openDesktopTab, openSessionTab, workspace } from '../workspace'
import EmptyState from './ui/EmptyState.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import SidePanel from './ui/SidePanel.vue'
import StatusBadge from './ui/StatusBadge.vue'

const { t, te } = useI18n()
const now = ref(performance.now())
const problem = ref<string | null>(null)
/** The session whose Disconnect waits for confirmation. */
const confirming = ref<{ name: string; kind: SessionRow['kind'] } | null>(null)
/** The RDP session that is being handed to an agent, and the agent chosen. */
const handing = ref<SessionRow | null>(null)
const handTo = ref<string>('')
let timer: number | undefined

onMounted(() => {
  timer = window.setInterval(() => (now.value = performance.now()), 1000)
})
onBeforeUnmount(() => window.clearInterval(timer))

const clock = (ms: number) => new Date(ms).toLocaleTimeString()
/** A path in pieces that each end with `/`, so a wrapped path breaks between directories before it breaks in a name. */
const pathParts = (path: string) => path.split(/(?<=\/)/)
/** A DOM id of the row: kind and name, since the name alone may be shared. */
const rowId = (s: SessionRow) => `session-${s.kind}-${s.name}`

type Tone = 'success' | 'warning' | 'danger' | 'info' | 'neutral'
const STATE: Record<SessionRow['state'], { tone: Tone; icon: IconName }> = {
  READY: { tone: 'success', icon: 'check' },
  BUSY: { tone: 'warning', icon: 'clock' },
  BLOCKED: { tone: 'danger', icon: 'ban' },
  CONNECTING: { tone: 'info', icon: 'refresh' },
  CLOSED: { tone: 'neutral', icon: 'power' },
  PAUSED: { tone: 'warning', icon: 'keyboard' },
  ENDED: { tone: 'neutral', icon: 'power' },
  // A tunnel row (not shown yet: services.ts keeps it out of the panel).
  OPEN: { tone: 'success', icon: 'check' },
}

/** The state's word: an RDP session says who has control. */
function stateText(s: SessionRow): string {
  if (s.kind !== 'rdp') return t(`sessions.state.${s.state}`)
  if (s.state === 'PAUSED') return s.paused?.by === 'agent' ? t('rdp.state.pausedByAgent') : t('rdp.state.PAUSED')
  return t(`rdp.state.${s.state === 'ENDED' ? 'ENDED' : 'READY'}`)
}

/** The systems of the session's host: one, several (a host may be in several systems), or none. */
function systemText(s: SessionRow): string {
  if (!s.systems.length) return t('sessions.systemNone')
  return s.systems.length === 1 ? t('sessions.system', { system: s.systems[0] }) : t('sessions.systems', { systems: s.systems.join(', ') })
}

/** The name of an agent of this window with its tab, when the tab is open: "Claude Code, tab 3". */
function agentName(cli: string, terminal: string | null): string {
  const tab = terminal ? workspace.tabs.find((x) => x.session.id === terminal) : undefined
  const name = t(`agent.cli.${cli}`)
  return tab ? t('sessions.holder.agent', { cli: name, tab: tab.number }) : t('sessions.holder.agentClosed', { cli: name })
}

/** The agent's tab, when its launch has one open: "Claude Code, tab 3". */
function holderText(s: SessionRow): string {
  const h = s.holder
  if (!h) return t('sessions.holder.free')
  if (h.kind === 'agent' && h.cli) return agentName(h.cli, h.terminal)
  return h.kind === 'selftest' ? t('sessions.holder.selftest', { id: h.id }) : t('sessions.holder.other', { id: h.id })
}

function leaseLeft(s: SessionRow): string {
  const ms = Math.max(0, (s.lease_left_secs ?? 0) * 1000 - (now.value - services.sessionsReceived))
  return formatTime(ms)
}

function lastResult(s: SessionRow): string {
  const l = s.last_command
  if (!l) return ''
  return l.state === 'ok' || l.state === 'failed' ? t(`sessions.last.${l.state}`, { code: l.exit_code ?? 0 }) : t(`sessions.last.${l.state}`)
}

async function act(fn: () => Promise<unknown>): Promise<boolean> {
  problem.value = null
  try {
    await fn()
    return true
  } catch (e) {
    problem.value = errorText(t, te, asApiError(e))
    return false
  }
}

function watchSession(s: SessionRow): void {
  if (s.kind === 'rdp') openDesktopTab(s.name)
  else openSessionTab(s.name)
}

/** The audit view is wide; the panel would narrow it, so it makes room. */
function showAudit(filter: { session?: string; conversation?: string }): void {
  closeSide()
  showView('audit', filter)
}

const pause = (s: SessionRow) => act(() => (s.kind === 'rdp' ? api.rdpSessionPause(s.name) : api.sessionPause(s.name)))
const resume = (s: SessionRow) => act(() => (s.kind === 'rdp' ? api.rdpSessionResume(s.name) : api.sessionResume(s.name)))

async function disconnect(): Promise<void> {
  const c = confirming.value
  confirming.value = null
  if (c) await act(() => (c.kind === 'rdp' ? api.rdpSessionDisconnect(c.name) : api.sessionDisconnect(c.name)))
}

// ---- handing an RDP session to an agent

/** The agents the session can be handed to: every running agent of the window except the one that holds it. */
const candidates = computed<AgentView[]>(() => {
  const s = handing.value
  return services.agents.filter((a) => !a.ended && !(s?.holder?.kind === 'agent' && s.holder.terminal === a.terminal))
})
const canHand = (s: SessionRow) => services.agents.some((a) => !a.ended && !(s.holder?.kind === 'agent' && s.holder.terminal === a.terminal))

function startHanding(s: SessionRow): void {
  handing.value = s
  handTo.value = candidates.value[0]?.conversation ?? ''
}

async function handOver(): Promise<void> {
  const s = handing.value
  const agent = services.agents.find((a) => a.conversation === handTo.value)
  handing.value = null
  if (!s || !agent) return
  const ok = await act(() => api.rdpSessionTakeover(s.name, agent.conversation))
  if (ok) announce(t('rdp.takeover.done', { name: s.name, agent: agentName(agent.cli, agent.terminal) }))
}
</script>

<template>
  <SidePanel
    id="sessions-panel"
    :open="services.sessionsOpen"
    :title="t('sessions.title')"
    testid="sessions-panel"
    close-testid="sessions-close"
    :close-label="t('sessions.close')"
    :close-tip="withKeys(t('sessions.close'), 'sessions')"
    @close="closeSide()"
  >
    <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="sessions-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
    <EmptyState v-if="!services.sessions.length" icon="sessions" testid="sessions-none">{{ t('sessions.none') }}</EmptyState>
    <article
      v-for="s in services.sessions"
      :key="`${s.kind}:${s.name}`"
      class="entry session"
      :class="{ paused: s.paused }"
      data-testid="session-row"
      :data-name="s.name"
      :data-kind="s.kind"
      :aria-labelledby="`${rowId(s)}-host ${rowId(s)}-kind`"
    >
      <div class="entry-line">
        <Icon :name="s.kind === 'rdp' ? 'monitor' : 'terminal'" class="session-kind" />
        <h3 :id="`${rowId(s)}-host`" class="session-host" data-testid="session-host">{{ s.host }}</h3>
        <span :id="`${rowId(s)}-kind`" class="visually-hidden">{{ t(`sessions.kind.${s.kind}`) }}</span>
        <span class="muted mono" data-testid="session-name">{{ s.name }}</span>
      </div>
      <p class="meta" data-testid="session-where">
        <span v-if="s.kind === 'rdp'" data-testid="session-desktop-size">{{ s.desktop ? t('rdp.row.desktop', { width: s.desktop.width, height: s.desktop.height }) : t('sessions.kind.rdp') }}</span>
        <span data-testid="session-system" :data-assigned="s.system_assigned" :data-count="s.systems.length">{{ systemText(s) }}</span>
        <span data-testid="session-account">{{ t('sessions.account', { account: s.account }) }}</span>
        <span class="mono" data-testid="session-target">{{ s.target }}</span>
      </p>
      <div class="entry-line">
        <StatusBadge :tone="STATE[s.state].tone" :icon="STATE[s.state].icon" data-testid="session-state" :data-state="s.state">{{ stateText(s) }}</StatusBadge>
      </div>
      <p v-if="s.paused" class="session-note">
        <Icon :name="s.kind === 'rdp' ? 'keyboard' : 'pause'" />
        <span data-testid="session-paused">{{
          s.kind === 'rdp' ? t('rdp.row.paused', { time: clock(s.paused.since_ms) }) : t('sessions.paused')
        }}</span>
      </p>
      <p class="holder" data-testid="session-holder" :data-kind="s.holder?.kind ?? 'free'" :data-id="s.holder?.id ?? ''">
        <Icon :name="s.holder ? 'agent' : 'dot'" />
        <span>{{ holderText(s) }}</span>
        <span v-if="s.holder" class="muted lease" data-testid="session-lease">{{ t('sessions.lease', { time: leaseLeft(s) }) }}</span>
      </p>
      <section v-if="s.jobs.length" class="job-bar" data-testid="session-jobs">
        <p class="panel-section-title">{{ t('sessions.jobs') }}</p>
        <p v-for="j in s.jobs" :key="j.id" class="job" data-testid="session-job" :data-id="j.id">
          <code>{{ j.command }}</code>
          <span class="muted">{{ t('sessions.jobSince', { time: clock(j.started_ms) }) }}</span>
        </p>
      </section>
      <p v-if="s.last_command" class="last" data-testid="session-last" :data-state="s.last_command.state">
        <span class="muted">{{ t('sessions.last.title') }}</span>
        <code>{{ s.last_command.text }}</code>
        <span class="muted">{{ clock(s.last_command.at_ms) }} · {{ lastResult(s) }}</span>
      </p>
      <div v-if="s.kind === 'rdp'" class="actions">
        <button type="button" class="btn btn-sm" data-testid="session-desktop" @click="watchSession(s)"><Icon name="monitor" />{{ t('rdp.row.view') }}</button>
        <button type="button" class="btn btn-sm" data-testid="session-audit" @click="showAudit({ session: s.name })"><Icon name="list" />{{ t('sessions.audit') }}</button>
        <button v-if="!s.paused" type="button" class="btn btn-sm" data-testid="session-pause" @click="pause(s)"><Icon name="keyboard" />{{ t('rdp.control.take') }}</button>
        <button v-else type="button" class="btn btn-sm btn-primary" data-testid="session-resume" @click="resume(s)"><Icon name="play" />{{ t('rdp.control.giveBack') }}</button>
        <button v-if="canHand(s)" type="button" class="btn btn-sm" data-testid="session-takeover" aria-haspopup="dialog" @click="startHanding(s)"><Icon name="agent" />{{ t('rdp.takeover.entry') }}</button>
        <button type="button" class="btn btn-sm btn-danger" data-testid="session-disconnect" @click="confirming = { name: s.name, kind: s.kind }"><Icon name="power" />{{ t('sessions.disconnect') }}</button>
      </div>
      <div v-else class="actions">
        <button type="button" class="btn btn-sm" data-testid="session-watch" @click="watchSession(s)"><Icon name="eye" />{{ t('sessions.watch') }}</button>
        <button type="button" class="btn btn-sm" data-testid="session-audit" @click="showAudit({ session: s.name })"><Icon name="list" />{{ t('sessions.audit') }}</button>
        <button v-if="!s.paused" type="button" class="btn btn-sm" data-testid="session-pause" @click="pause(s)"><Icon name="pause" />{{ t('sessions.pause') }}</button>
        <button v-else type="button" class="btn btn-sm btn-primary" data-testid="session-resume" @click="resume(s)"><Icon name="play" />{{ t('sessions.handBack') }}</button>
        <button type="button" class="btn btn-sm btn-danger" data-testid="session-disconnect" @click="confirming = { name: s.name, kind: s.kind }"><Icon name="power" />{{ t('sessions.disconnect') }}</button>
      </div>
    </article>

    <h3 class="panel-section-title">{{ t('sessions.agents') }}</h3>
    <p v-if="!services.agents.length" class="muted" data-testid="sessions-agents-none">{{ t('sessions.agentsNone') }}</p>
    <article v-for="a in services.agents" :key="a.terminal" class="entry agent-row" data-testid="sessions-agent" :data-terminal="a.terminal" :data-ended="a.ended">
      <div class="entry-line">
        <Icon name="agent" />
        <strong>{{ t(`agent.cli.${a.cli}`) }}</strong>
      </div>
      <!-- The whole path, wrapped: the bar above the agent's terminal shows it on one line and may cut it. -->
      <p class="agent-directory" data-testid="sessions-agent-directory" :data-directory="a.current_directory">
        <Icon name="folder" /><span class="visually-hidden">{{ t('agent.directoryLabel') }}</span><code><template v-for="(part, i) in pathParts(a.current_directory)" :key="i">{{ part }}<wbr /></template></code>
      </p>
      <p v-if="a.current_directory !== a.directory" class="meta agent-started" data-testid="sessions-agent-started">
        {{ t('agent.startedIn', { directory: a.directory }) }}
      </p>
      <div class="entry-line">
        <StatusBadge v-if="a.ended" icon="power">{{ t('sessions.agentEnded') }}</StatusBadge>
        <StatusBadge v-else-if="a.guard === 'guarded'" tone="success" icon="shieldCheck">{{ t('agent.guard.guarded') }}</StatusBadge>
        <StatusBadge v-else-if="a.guard === 'checking'" icon="clock">{{ t('agent.guard.checking') }}</StatusBadge>
        <StatusBadge v-else tone="danger" icon="shieldOff">{{ t('agent.guard.notGuarded') }}</StatusBadge>
      </div>
      <p v-if="a.used.length" class="meta">{{ t('sessions.agentUsed', { tools: a.used.join(', ') }) }}</p>
      <div class="actions">
        <button type="button" class="btn btn-sm" data-testid="agent-audit" @click="showAudit({ conversation: a.conversation })"><Icon name="list" />{{ t('sessions.audit') }}</button>
      </div>
    </article>

    <ModalDialog
      v-if="confirming"
      :key="`${confirming.kind}:${confirming.name}`"
      labelledby="disconnect-title"
      describedby="disconnect-text"
      @cancel="confirming = null"
      @dismissed="confirming = null"
    >
      <div class="modal-body" data-testid="confirm-disconnect" :data-kind="confirming.kind">
        <div class="modal-head">
          <Icon name="power" />
          <h2 id="disconnect-title">{{ t('sessions.confirm.title', { name: confirming.name }) }}</h2>
        </div>
        <p id="disconnect-text">{{ confirming.kind === 'rdp' ? t('rdp.confirm.text') : t('sessions.confirm.text') }}</p>
        <div class="actions">
          <button type="button" class="btn" autofocus data-testid="confirm-cancel" @click="confirming = null">{{ t('sessions.confirm.cancel') }}</button>
          <button type="button" class="btn btn-danger" data-testid="confirm-ok" @click="disconnect()">{{ t('sessions.confirm.ok') }}</button>
        </div>
      </div>
    </ModalDialog>

    <!-- Handing an RDP session to an agent: one native radio group in a form (the keyboard's way through a choice). -->
    <ModalDialog v-if="handing" :key="`hand:${handing.name}`" labelledby="takeover-title" describedby="takeover-text" @cancel="handing = null" @dismissed="handing = null">
      <form class="modal-body" data-testid="takeover-dialog" @submit.prevent="handOver()">
        <div class="modal-head">
          <Icon name="agent" />
          <h2 id="takeover-title">{{ t('rdp.takeover.title', { name: handing.name }) }}</h2>
        </div>
        <p id="takeover-text">{{ t('rdp.takeover.text') }}</p>
        <fieldset class="choice-list">
          <legend>{{ t('rdp.takeover.legend') }}</legend>
          <label v-for="(a, i) in candidates" :key="a.terminal" class="choice" data-testid="takeover-agent" :data-conversation="a.conversation">
            <input v-model="handTo" type="radio" name="takeover-agent" :value="a.conversation" :autofocus="i === 0" />
            <span class="choice-text">
              <span>{{ agentName(a.cli, a.terminal) }}</span>
              <span class="muted choice-detail">{{ a.current_directory }}</span>
            </span>
          </label>
        </fieldset>
        <div class="actions">
          <button type="button" class="btn" data-testid="takeover-cancel" @click="handing = null">{{ t('sessions.confirm.cancel') }}</button>
          <button type="submit" class="btn btn-primary" data-testid="takeover-ok" :disabled="!handTo">{{ t('rdp.takeover.ok') }}</button>
        </div>
      </form>
    </ModalDialog>
  </SidePanel>
</template>
