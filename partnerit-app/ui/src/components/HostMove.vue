<script setup lang="ts">
// "Move to a system…": one host from its menu, or several chosen in the list of a system (KbMembers.vue). A form in a modal
// dialog (forms/forms, ui-components/dialog): from which system, to which one (there already, or made in the same step),
// and under it what the core says will happen, read again whenever the target changes. What goes along is stated, not
// asked: the notes and the issues of the hosts always go with them. A problem stands at the field that can solve it.
//
// A move that stopped half way (`unfinished`) is completed by the core when it starts next. The dialog then offers nothing
// but to close: doing it again would not be the same step.
import { computed, nextTick, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, type ApiError } from '../api'
import { moveHosts, previewMove, type HostMoved, type HostMovePreview, type MoveAgent, type MoveAsk } from '../host-move'
import { hostRow, kb, systemRow } from '../kb'
import type { HostRow } from '../kb-api'
import { kbErrorText } from '../kb-text'
import { hostName } from '../registry'
import { showRefusal } from '../scroll-ends'
import { services } from '../services'
import { systemOption, systemWords, workspaceOfSystem } from '../system-place'
import { hasWorkspaces, workspacePath } from '../workspace-scope'
import { agentInWorkspace } from '../workspace-text'
import { useShortWindow } from '../short-window'
import ApproveButton from './ui/ApproveButton.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'
import WorkspaceSelect from './WorkspaceSelect.vue'

const props = defineProps<{ hosts: HostRow[]; from: string }>()
const emit = defineEmits<{ cancel: []; moved: [done: HostMoved]; unfinished: [] }>()
const { t, te } = useI18n()
/** Not chosen yet: a workspace is never assumed, since the same prefix may be free in one and used in another. */
const UNSET = '?'
const FEW = 5

/** One host can be in several systems: it leaves one of them and keeps the others. */
const sources = computed(() => (props.hosts.length === 1 ? props.hosts[0]!.system_ids : [props.from]).flatMap((id) => systemRow(id) ?? []))
const from = ref(props.from)
const source = computed(() => systemRow(from.value))
const others = computed(() => kb.systems.filter((s) => s.id !== from.value))
const kind = ref<'old' | 'new'>(others.value.length ? 'old' : 'new')
const f = reactive({
  system: '',
  // The same name and prefix may stand in another workspace, which is the usual reason for a new system here.
  name: hasWorkspaces() ? (source.value?.name ?? '') : '',
  prefix: hasWorkspaces() ? (source.value?.prefix ?? '') : '',
  workspace: hasWorkspaces() ? UNSET : '',
})
const errors = reactive<Record<'system' | 'name' | 'prefix' | 'workspace', string | null>>({ system: null, name: null, prefix: null, workspace: null })
const form = ref<HTMLFormElement | null>(null)
const preview = ref<HostMovePreview | null>(null)
const reading = ref(false)
const busy = ref(false)
const unfinished = ref(false)
const problem = ref<string | null>(null)

const PREFIX = /^[a-z][a-z0-9]{1,11}$/
/** What is asked of the core; null while the target is not complete. */
const ask = computed<MoveAsk | null>(() => {
  const base = { hostIds: props.hosts.map((h) => h.host_id), from: from.value }
  if (kind.value === 'old') return f.system && f.system !== from.value ? { ...base, to: f.system } : null
  const [name, prefix] = [f.name.trim(), f.prefix.trim()]
  return name && PREFIX.test(prefix) && f.workspace !== UNSET ? { ...base, new: { name, prefix, workspace: f.workspace || null } } : null
})

let generation = 0
let timer: number | undefined
watch(
  () => JSON.stringify(ask.value),
  () => {
    window.clearTimeout(timer)
    generation++
    preview.value = null
    problem.value = null
    reading.value = Boolean(ask.value)
    if (ask.value) timer = window.setTimeout(() => void read(), kind.value === 'new' ? 300 : 0)
  },
)
onBeforeUnmount(() => {
  window.clearTimeout(timer)
  generation++
})
watch(from, () => f.system === from.value && (f.system = ''))

async function read(): Promise<void> {
  const mine = ++generation
  const asked = ask.value
  if (!asked) return
  reading.value = true
  try {
    const answer = await previewMove(asked)
    if (mine !== generation) return
    preview.value = answer
    place(answer.problems, answer.prefix_used_by)
  } catch (e) {
    if (mine === generation) refuse(asApiError(e))
  } finally {
    if (mine === generation) reading.value = false
  }
}

/** Each problem of the target stands at its field; what no field can solve stands above the buttons. */
function place(problems: string[], usedBy: string | null): void {
  for (const p of problems) {
    if (p === 'prefix_used') errors.prefix = t('hostMove.problem.prefix_used', { prefix: f.prefix.trim(), system: (usedBy && systemRow(usedBy)?.name) || t('registry.dialog.field.system') })
    else if (p === 'prefix_unavailable') errors.prefix = t('hostMove.problem.prefix_unavailable', { prefix: f.prefix.trim() })
    else if (p === 'id_taken' || p === 'same_system') errors[kind.value === 'old' ? 'system' : 'prefix'] = t(`hostMove.problem.${p}`)
    else problem.value = t('hostMove.problem.host_not_in_system')
  }
}
function refuse(e: ApiError): void {
  if (Array.isArray(e.data?.problems)) place(e.data.problems as string[], (e.data.held_by as string | null) ?? null)
  else if (e.code === 'registry_invalid' && e.data?.field === 'prefix') errors.prefix = t('registry.dialog.error.prefix')
  else if (e.code === 'registry_invalid') errors.name = t('registry.dialog.error.nameRefused')
  else if (e.code === 'host_move_failed') problem.value = t('hostMove.failed')
  else problem.value = kbErrorText(t, te, e)
}

function validate(): boolean {
  if (kind.value === 'old') errors.system = f.system ? errors.system : t('registry.dialog.error.system')
  else {
    const name = f.name.trim()
    errors.name = !name ? t('registry.dialog.error.nameRequired') : [...name].length > 100 ? t('registry.dialog.error.nameLong') : null
    if (!PREFIX.test(f.prefix.trim())) errors.prefix = t('registry.dialog.error.prefix')
    errors.workspace = f.workspace === UNSET ? t('hostMove.chooseWorkspace') : null
  }
  return !(kind.value === 'old' ? errors.system : errors.name || errors.prefix || errors.workspace)
}
async function focusError(): Promise<void> {
  await nextTick()
  form.value?.querySelector<HTMLElement>('[aria-invalid=true]')?.focus()
}

async function move(): Promise<void> {
  if (busy.value) return
  if (!validate()) return focusError()
  // What will happen is read first; the button acts on what the person could see.
  if (reading.value || !ask.value || !preview.value?.can_move) return
  busy.value = true
  problem.value = null
  try {
    emit('moved', await moveHosts(ask.value))
  } catch (e) {
    const err = asApiError(e)
    unfinished.value = err.code === 'host_move_failed' && err.data?.unfinished === true
    if (unfinished.value) emit('unfinished')
    else refuse(err)
    busy.value = false
    await nextTick()
    if (unfinished.value) form.value?.querySelector<HTMLElement>('[data-testid=host-move-close]')?.focus()
    else await focusError()
  }
}
const leave = () => !busy.value && emit('cancel')

// ---- the words of the preview

const title = computed(() => (props.hosts.length === 1 ? t('hostMove.titleOne', { host: hostName(props.hosts[0]!) }) : t('hostMove.titleMany', { n: props.hosts.length })))
const nameOf = (h: { host_id: string; short_id: string; name: string | null }) => {
  const row = hostRow(h.host_id)
  return row ? hostName(row) : (h.name ?? h.short_id)
}
const hostByShort = (short: string) => {
  const row = [...kb.systems.flatMap((s) => s.hosts), ...kb.unassigned].find((h) => h.short_id === short)
  return row ? hostName(row) : short
}
const agents = (list: MoveAgent[]) =>
  list
    .map((a) => {
      const view = services.agents.find((x) => x.terminal === a.terminal)
      return view ? agentInWorkspace(t, view) : t(`agent.cli.${a.cli}`)
    })
    .join(', ')
/** With the same prefix an issue may keep its identifier. */
const renamed = computed(() => preview.value?.issues_moving.some((i) => i.new_id !== i.id) ?? false)
const staysElsewhere = computed(() => (preview.value?.hosts ?? []).filter((h) => h.other_systems.length))
/** In an ordinary window the button waits only for what the move takes away; what goes along is a list that says it goes on. */
const short = useShortWindow()
const decides = computed(() => {
  const p = preview.value
  return short.value || Boolean(p && (p.agents_losing_access.length || p.links_cut.length || p.issues_staying.length))
})
/** The workspace the notes come to, when it is not the one they are in. */
const readers = computed(() => {
  if (!hasWorkspaces() || !preview.value?.notes) return ''
  const to = kind.value === 'old' ? (systemRow(f.system)?.workspace ?? '') : f.workspace
  return to && to !== (source.value?.workspace ?? '') ? workspacePath(to) : ''
})
</script>

<template>
  <ModalDialog labelledby="host-move-title" @cancel="leave()" @dismissed="leave()">
    <form ref="form" class="modal-body" novalidate data-testid="host-move" :data-ready="preview?.can_move || undefined" @submit.prevent="move()">
      <div class="modal-head">
        <Icon name="layers" />
        <h2 id="host-move-title">{{ title }}</h2>
      </div>
      <template v-if="unfinished">
        <p class="message" data-tone="warning" role="alert" data-testid="host-move-unfinished"><Icon name="alert" /><span>{{ t('hostMove.unfinished') }}</span></p>
        <div class="actions"><button type="button" class="btn" data-testid="host-move-close" @click="emit('cancel')">{{ t('hostMove.close') }}</button></div>
      </template>
      <template v-else>
        <ScrollArea :label="title">
          <FormField v-if="sources.length > 1" id="host-move-from" :label="t('hostMove.from')" :hint="t('hostMove.fromHint')">
            <template #default="{ describedby }">
              <span class="select-wrap">
                <select id="host-move-from" v-model="from" class="input" name="host-move-from" :aria-describedby="describedby" :disabled="busy" data-testid="host-move-from">
                  <option v-for="s in sources" :key="s.id" :value="s.id">{{ systemOption(t, s, true) }}</option>
                </select>
                <Icon name="chevronDown" />
              </span>
            </template>
          </FormField>
          <p v-else-if="source" data-testid="host-move-from-one"><span class="muted">{{ t('hostMove.from') }}:</span> {{ systemOption(t, source, true) }}</p>

          <fieldset v-if="others.length" class="choice-list" :disabled="busy">
            <legend>{{ t('hostMove.to') }}</legend>
            <label class="choice"><input v-model="kind" type="radio" name="host-move-kind" value="old" autofocus data-testid="host-move-old" /><span>{{ t('hostMove.old') }}</span></label>
            <label class="choice"><input v-model="kind" type="radio" name="host-move-kind" value="new" data-testid="host-move-new" /><span>{{ t('hostMove.new') }}</span></label>
          </fieldset>

          <FormField v-if="kind === 'old'" id="host-move-system" :label="t('registry.dialog.field.system')" :error="errors.system" error-testid="host-move-system-error">
            <template #default="{ describedby, invalid }">
              <span class="select-wrap">
                <select id="host-move-system" v-model="f.system" class="input" name="host-move-system" :aria-describedby="describedby" :aria-invalid="invalid" :disabled="busy" data-testid="host-move-system" @change="errors.system = null">
                  <option value="" disabled>{{ t('registry.dialog.field.systemChoose') }}</option>
                  <option v-for="s in others" :key="s.id" :value="s.id">{{ systemOption(t, s, true) }}</option>
                </select>
                <Icon name="chevronDown" />
              </span>
            </template>
          </FormField>
          <template v-else>
            <!-- Where first: whether a prefix is free depends on it. -->
            <FormField v-if="hasWorkspaces()" id="host-move-workspace" :label="t('workspaces.one')" :hint="t('workspaces.form.where')" :error="errors.workspace" error-testid="host-move-workspace-error">
              <template #default="{ describedby, invalid }">
                <WorkspaceSelect id="host-move-workspace" v-model="f.workspace" :none="t('workspaces.none')" :choose="{ value: UNSET, text: t('hostMove.chooseWorkspace') }" :describedby="describedby" :invalid="invalid" :disabled="busy" testid="host-move-workspace" @change="(errors.workspace = null), (errors.prefix = null)" />
              </template>
            </FormField>
            <FormField id="host-move-name" :label="t('registry.dialog.field.name')" :error="errors.name" error-testid="host-move-name-error">
              <template #default="{ describedby, invalid }">
                <input id="host-move-name" v-model="f.name" class="input" type="text" name="system-name" autocomplete="off" :aria-describedby="describedby" :aria-invalid="invalid" :disabled="busy" data-testid="host-move-name" @input="errors.name = null" />
              </template>
            </FormField>
            <FormField id="host-move-prefix" :label="t('registry.dialog.field.prefix')" :hint="t('registry.dialog.field.prefixHint')" :error="errors.prefix" error-testid="host-move-prefix-error">
              <template #default="{ describedby, invalid }">
                <input id="host-move-prefix" v-model="f.prefix" class="input host-prefix" type="text" name="system-prefix" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" :disabled="busy" data-testid="host-move-prefix" @input="errors.prefix = null" />
              </template>
            </FormField>
          </template>

          <!-- What the core says will happen with this target. -->
          <div class="stack host-move-effect" aria-live="polite" :aria-busy="reading" data-testid="host-move-effect">
            <LoadingState v-if="reading" :label="t('hostMove.reading')" :text="t('hostMove.reading')" />
            <template v-else-if="preview">
              <h3>{{ t('hostMove.goes') }}</h3>
              <ul>
                <li data-testid="host-move-hosts">{{ t('hostMove.hosts', { hosts: preview.hosts.map(nameOf).join(', ') }) }}</li>
                <li data-testid="host-move-notes">{{ preview.notes ? t('hostMove.notes', { n: preview.notes }) : t('hostMove.notesNone') }}<template v-if="readers">{{ ' ' }}{{ t('hostMove.readers', { workspace: readers }) }}</template></li>
                <li data-testid="host-move-issues" :data-count="preview.issues_moving.length">
                  {{ preview.issues_moving.length ? t(renamed ? 'hostMove.issues' : 'hostMove.issuesSame', { n: preview.issues_moving.length }) : t('hostMove.issuesNone') }}
                  <ul v-if="preview.issues_moving.length" class="host-move-ids">
                    <li v-for="i in preview.issues_moving.slice(0, FEW)" :key="i.id"><code>{{ i.id }}</code> <template v-if="i.new_id !== i.id"><Icon name="arrowRight" /><span class="visually-hidden">{{ t('hostMove.becomes') }}</span> <code>{{ i.new_id }}</code> </template><span>{{ i.title }}</span></li>
                    <li v-if="preview.issues_moving.length > FEW" class="muted">{{ t('hostMove.more', { n: preview.issues_moving.length - FEW }) }}</li>
                  </ul>
                </li>
              </ul>
              <template v-if="preview.issues_staying.length || staysElsewhere.length || preview.links_cut.length">
                <h3>{{ t('hostMove.stays', { system: preview.from.name }) }}</h3>
                <ul>
                  <li v-if="preview.issues_staying.length" data-testid="host-move-staying" :data-count="preview.issues_staying.length">
                    {{ t('hostMove.staying', { n: preview.issues_staying.length }) }}
                    <ul class="host-move-ids">
                      <li v-for="i in preview.issues_staying.slice(0, FEW)" :key="i.id"><code>{{ i.id }}</code> <span>{{ i.title }}</span> <span class="muted">{{ t('hostMove.alsoAbout', { hosts: i.staying_hosts.map(hostByShort).join(', ') }) }}</span></li>
                      <li v-if="preview.issues_staying.length > FEW" class="muted">{{ t('hostMove.more', { n: preview.issues_staying.length - FEW }) }}</li>
                    </ul>
                  </li>
                  <li v-if="preview.links_cut.length" data-testid="host-move-links">{{ t('hostMove.links', { n: preview.links_cut.length }) }}</li>
                  <li v-for="h in staysElsewhere" :key="h.host_id" data-testid="host-move-elsewhere">{{ t('hostMove.elsewhere', { host: nameOf(h), systems: h.other_systems.join(', ') }) }}</li>
                </ul>
              </template>
              <p v-if="preview.agents_losing_access.length" class="message" data-tone="warning" data-testid="host-move-lose"><Icon name="alert" /><span>{{ t('workspaces.move.lose', { agents: agents(preview.agents_losing_access) }) }}</span></p>
              <p v-if="preview.agents_gaining_access.length" class="message" data-tone="info" data-testid="host-move-gain"><Icon name="info" /><span>{{ t('workspaces.move.gain', { agents: agents(preview.agents_gaining_access) }) }}</span></p>
            </template>
            <p v-else-if="!problem" class="field-hint">{{ t('hostMove.chooseFirst') }}</p>
          </div>
          <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="host-move-problem" @vue:mounted="showRefusal"><Icon name="alert" /><span>{{ problem }}</span></p>
        </ScrollArea>
        <div v-if="busy" class="core-register-busy" role="status"><LoadingState :label="t('hostMove.busy')" /><span>{{ t('hostMove.busy') }}</span></div>
        <div class="actions">
          <button type="button" class="btn" :disabled="busy" data-testid="host-move-cancel" @click="leave()">{{ t('registry.dialog.cancel') }}</button>
          <ApproveButton own :when="decides" type="submit" class="btn btn-primary" :aria-disabled="busy || reading || (preview !== null && !preview.can_move)" data-testid="host-move-ok">{{ t('workspaces.move.ok') }}</ApproveButton>
        </div>
      </template>
    </form>
  </ModalDialog>
</template>
