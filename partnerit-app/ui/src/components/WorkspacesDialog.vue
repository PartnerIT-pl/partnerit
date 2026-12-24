<script setup lang="ts">
// The dialog that manages the workspaces (ui.workspacesOpen): opened from the head of the Systems view, which is also the
// way to the first workspace. One dialog with three contents, one at a time: the
// tree with what is in each workspace, the form of one workspace, and the question before one is deleted. Escape and
// Cancel go from the form and the question back to the tree, and from the tree out.
//
// Systems and hosts are not moved here: that is done on the page of each, where the person sees what it is.
//
// Deleting removes a name, not the content: everything in it moves one level up. The question lists what moves and where
// to, and who it concerns (running agents keep seeing the same), and asks nothing to be typed. The core refuses when the
// content changed since it was read; then the new content is shown and the person decides again.
import { computed, nextTick, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError } from '../api'
import { announce } from '../notify'
import { ui } from '../panels'
import { choose, chosen, pathText, SCOPED_VIEWS, reloadWorkspaces, rowById, scope, tree, within, WORKSPACE_DEPTH_MAX, WORKSPACE_NAME_MAX, workspacesApi, type WorkspaceDeleteInfo, type WorkspaceRow } from '../workspace-scope'
import { agentInWorkspace, workspaceErrorText } from '../workspace-text'
import ApproveButton from './ui/ApproveButton.vue'
import EmptyState from './ui/EmptyState.vue'
import { showRefusal } from '../scroll-ends'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import RowMenu, { type RowAction } from './ui/RowMenu.vue'
import ScrollArea from './ui/ScrollArea.vue'
import WorkspaceSelect from './WorkspaceSelect.vue'

const { t, te } = useI18n()
const root = ref<HTMLElement | null>(null)
const step = ref<'tree' | 'form' | 'delete'>(scope.rows.length ? 'tree' : 'form')
const busy = ref(false)
const problem = ref<string | null>(null)
const done = ref<string | null>(null)

const focusIn = (selector: string) => void nextTick(() => requestAnimationFrame(() => root.value?.querySelector<HTMLElement>(selector)?.focus()))

/** Back to the tree; the keyboard stands at the workspace it was about, else at "Add workspace". */
function toTree(id?: string): void {
  problem.value = null
  step.value = 'tree'
  focusIn(id && rowById(id) ? `[data-testid=workspace-row][data-id="${id}"] [data-testid=workspace-row-menu]` : '[data-testid=workspace-add]')
}
function leave(): void {
  // The first workspace is not made yet: there is no tree to go back to.
  if (step.value !== 'tree' && scope.rows.length) toTree(step.value === 'form' ? f.id : info.value?.workspace.id)
  else ui.workspacesOpen = false
}

// ---- one workspace: adding, renaming, moving under another

const f = reactive({ id: '', name: '', parent: '' })
const nameError = ref<string | null>(null)
const parentError = ref<string | null>(null)
/** What an edited workspace cannot stand in: itself and what is inside it. */
const inside = computed(() => (f.id ? within(f.id) : new Set<string>()))

function edit(row: WorkspaceRow | null, parent = ''): void {
  Object.assign(f, { id: row?.id ?? '', name: row?.name ?? '', parent: row ? (row.parent ?? '') : parent })
  nameError.value = parentError.value = problem.value = done.value = null
  step.value = 'form'
  focusIn('#workspace-form-name')
}

const depthOf = (id: string) => rowById(id)?.path.length ?? 0
async function save(): Promise<void> {
  if (busy.value) return
  const name = f.name.trim()
  problem.value = null
  const was = rowById(f.id)
  const parent = f.parent || null
  // The same rules as the core's: told before anything is sent.
  nameError.value = !name
    ? t('workspaces.form.nameRequired')
    : [...name].length > WORKSPACE_NAME_MAX
      ? t('workspaces.form.nameLong', { max: WORKSPACE_NAME_MAX })
      : scope.rows.some((r) => r.id !== f.id && r.parent === parent && r.name.toLowerCase() === name.toLowerCase())
        ? t('workspaces.errors.workspace_name_taken')
        : null
  const height = was ? Math.max(...[...inside.value].map(depthOf)) - was.path.length + 1 : 1
  parentError.value = parent && depthOf(parent) + height > WORKSPACE_DEPTH_MAX ? t('workspaces.form.deep', { max: WORKSPACE_DEPTH_MAX }) : null
  if (nameError.value || parentError.value) return focusIn('[aria-invalid=true]')
  busy.value = true
  let saved: WorkspaceRow | undefined
  try {
    if (!was) saved = await workspacesApi.create(name, parent)
    else {
      // Two changes are two records; the move first, so that a name taken at the old place does not stop it.
      if ((was.parent ?? null) !== parent) saved = await workspacesApi.move(was.id, parent)
      if (was.name !== name) saved = await workspacesApi.rename(was.id, name)
    }
    await reloadWorkspaces()
    done.value = !was ? t('workspaces.manage.created', { name }) : t('workspaces.manage.changed', { name })
    toTree(saved?.id ?? was?.id)
  } catch (e) {
    const error = asApiError(e)
    if (error.code === 'registry_invalid') nameError.value = t('workspaces.errors.registry_invalid')
    else if (error.code === 'workspace_name_taken') nameError.value = t('workspaces.errors.workspace_name_taken')
    else if (error.code === 'workspace_cycle') parentError.value = t('workspaces.errors.workspace_cycle')
    else problem.value = workspaceErrorText(t, te, error)
    void reloadWorkspaces()
    focusIn('[aria-invalid=true]')
  } finally {
    busy.value = false
  }
}

// ---- deleting

const info = ref<WorkspaceDeleteInfo | null>(null)
async function askDelete(row: WorkspaceRow): Promise<void> {
  done.value = problem.value = null
  try {
    info.value = await workspacesApi.deleteInfo(row.id)
    step.value = 'delete'
    focusIn('[data-testid=workspace-delete-cancel]')
  } catch (e) {
    problem.value = workspaceErrorText(t, te, asApiError(e))
    void reloadWorkspaces()
  }
}
const ids = (list: { id: string }[]) => list.map((x) => x.id)
async function remove(): Promise<void> {
  if (busy.value || !info.value) return
  const { workspace, systems, hosts, children } = info.value
  busy.value = true
  problem.value = null
  // The person's own filters go where the content goes, without the notification meant for a deletion by someone else.
  const stood = SCOPED_VIEWS.filter((v) => chosen[v].value?.id === workspace.id)
  try {
    const { target } = await workspacesApi.delete(workspace.id, { systems: ids(systems), hosts: ids(hosts), children: ids(children) })
    for (const v of stood) choose(v, target?.id ?? null)
    await reloadWorkspaces()
    done.value = t('workspaces.manage.deleted', { name: workspace.name })
    if (scope.rows.length) toTree()
    else {
      ui.workspacesOpen = false
      announce(done.value)
    }
  } catch (e) {
    const error = asApiError(e)
    problem.value = workspaceErrorText(t, te, error)
    if (error.code === 'workspace_changed') info.value = await workspacesApi.deleteInfo(workspace.id).catch(() => info.value)
    void reloadWorkspaces()
  } finally {
    busy.value = false
  }
}

const rowActions = (w: WorkspaceRow): RowAction[] => [
  { label: t('workspaces.manage.edit'), icon: 'sliders', testid: 'workspace-edit', run: () => edit(w) },
  ...(w.path.length < WORKSPACE_DEPTH_MAX ? [{ label: t('workspaces.manage.addInside'), icon: 'plus' as const, testid: 'workspace-add-inside', run: () => edit(null, w.id) }] : []),
  { label: t('workspaces.manage.delete'), icon: 'trash', testid: 'workspace-delete', apart: true, run: () => void askDelete(w) },
]
const contents = (w: { systems: number; hosts: number }) => [w.systems ? t('workspaces.manage.systems', { n: w.systems }) : '', w.hosts ? t('workspaces.manage.hosts', { n: w.hosts }) : ''].filter(Boolean).join(', ') || t('workspaces.manage.nothing')
</script>

<template>
  <ModalDialog labelledby="workspaces-title" :closedby="step === 'tree' ? 'any' : 'closerequest'" @cancel="leave()" @dismissed="ui.workspacesOpen = false">
    <div ref="root" class="modal-body" data-testid="workspaces-dialog" :data-step="step">
      <template v-if="step === 'tree'">
        <div class="modal-head">
          <Icon name="workspace" />
          <h2 id="workspaces-title">{{ t('workspaces.title') }}</h2>
        </div>
        <p class="field-hint">{{ t('workspaces.manage.hint') }}</p>
        <p v-if="scope.shared" class="field-hint" data-testid="workspaces-shared">{{ t('workspaces.manage.shared') }}</p>
        <p v-if="done" class="message" data-tone="info" role="status" data-testid="workspaces-done"><Icon name="check" /><span>{{ done }}</span></p>
        <p v-if="problem" class="message" data-tone="danger" role="alert" @vue:mounted="showRefusal" data-testid="workspaces-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
        <EmptyState v-if="!scope.rows.length" icon="workspace" testid="workspaces-none">{{ t('workspaces.manage.none') }}</EmptyState>
        <ScrollArea v-else :label="t('workspaces.title')">
          <ul class="workspace-rows" data-testid="workspace-rows">
            <li v-for="w in tree" :key="w.id" class="workspace-row" :style="{ '--depth': w.depth }" data-testid="workspace-row" :data-id="w.id">
              <span class="workspace-row-text">
                <span class="workspace-row-name"><span v-if="w.depth" class="visually-hidden">{{ w.path.slice(0, -1).join(' / ') }} / </span>{{ w.name }}</span>
                <span class="muted workspace-row-meta">{{ contents(w) }}</span>
              </span>
              <RowMenu :of="pathText(w)" :actions="rowActions(w)" testid="workspace-row-menu" />
            </li>
            <li v-if="scope.none.systems || scope.none.hosts" class="workspace-row workspace-row-rest" data-testid="workspace-rest">
              <span class="workspace-row-text">
                <span>{{ t('workspaces.none') }}</span>
                <span class="muted workspace-row-meta">{{ contents(scope.none) }}</span>
              </span>
            </li>
          </ul>
        </ScrollArea>
        <div class="actions">
          <button type="button" class="btn" data-testid="workspace-add" autofocus @click="edit(null)"><Icon name="plus" />{{ t('workspaces.manage.add') }}</button>
          <button type="button" class="btn" data-testid="workspaces-close" @click="ui.workspacesOpen = false">{{ t('workspaces.manage.close') }}</button>
        </div>
      </template>

      <form v-else-if="step === 'form'" class="prompt-form workspace-form" novalidate data-testid="workspace-form" :data-edit="Boolean(f.id) || undefined" @submit.prevent="save()">
        <div class="modal-head">
          <Icon name="workspace" />
          <h2 id="workspaces-title">{{ f.id ? t('workspaces.form.editTitle', { name: rowById(f.id)?.name ?? '' }) : t('workspaces.manage.add') }}</h2>
        </div>
        <p v-if="!scope.rows.length" class="field-hint">{{ t('workspaces.manage.first') }}</p>
        <FormField id="workspace-form-name" :label="t('workspaces.form.name')" :hint="t('workspaces.form.nameHint')" :error="nameError" error-testid="workspace-form-name-error">
          <template #default="{ describedby, invalid }">
            <input id="workspace-form-name" v-model="f.name" class="input" type="text" name="workspace-name" autocomplete="off" autofocus :aria-describedby="describedby" :aria-invalid="invalid" data-testid="workspace-form-name" @input="nameError = null" />
          </template>
        </FormField>
        <FormField v-if="scope.rows.length > (f.id ? 1 : 0)" id="workspace-form-parent" :label="t('workspaces.form.parent')" :hint="f.id ? t('workspaces.form.parentHintEdit') : undefined" :error="parentError" error-testid="workspace-form-parent-error">
          <template #default="{ describedby, invalid }">
            <WorkspaceSelect id="workspace-form-parent" v-model="f.parent" :none="t('workspaces.form.top')" :without="inside" :describedby="describedby" :invalid="invalid" testid="workspace-form-parent" @change="parentError = nameError = null" />
          </template>
        </FormField>
        <p v-if="scope.shared" class="field-hint">{{ t('workspaces.manage.shared') }}</p>
        <p v-if="problem" class="message" data-tone="danger" role="alert" @vue:mounted="showRefusal" data-testid="workspace-form-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
        <div class="actions">
          <button type="button" class="btn" data-testid="workspace-form-cancel" @click="leave()">{{ t('workspaces.form.cancel') }}</button>
          <button type="submit" class="btn btn-primary" :aria-disabled="busy" data-testid="workspace-form-save">{{ t(f.id ? 'workspaces.form.save' : 'workspaces.manage.add') }}</button>
        </div>
      </form>

      <template v-else-if="info">
        <div class="modal-head">
          <Icon name="trash" />
          <h2 id="workspaces-title">{{ t('workspaces.delete.title', { name: info.workspace.name }) }}</h2>
        </div>
        <p v-if="problem" class="message" data-tone="danger" role="alert" @vue:mounted="showRefusal" data-testid="workspace-delete-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
        <ScrollArea :label="t('workspaces.delete.what')">
          <div class="stack" data-testid="workspace-delete-what">
            <template v-if="info.systems.length || info.hosts.length || info.children.length">
              <p>{{ info.target ? t('workspaces.delete.movesTo', { target: pathText(info.target) }) : t('workspaces.delete.movesOut') }}</p>
              <dl class="workspace-moves">
                <template v-for="[key, list] in [['children', info.children], ['systems', info.systems], ['hosts', info.hosts]] as const" :key="key">
                  <template v-if="list.length">
                    <dt>{{ t(`workspaces.delete.${key}`, { n: list.length }) }}</dt>
                    <dd>{{ list.map((x) => x.name).join(', ') }}</dd>
                  </template>
                </template>
              </dl>
            </template>
            <p v-else>{{ t('workspaces.delete.empty') }}</p>
            <p v-if="info.agents.length" data-testid="workspace-delete-agents">{{ t('workspaces.delete.agents', { agents: info.agents.map((a) => agentInWorkspace(t, a)).join(', ') }) }}</p>
            <p v-if="scope.shared">{{ t('workspaces.delete.shared') }}</p>
          </div>
        </ScrollArea>
        <div class="actions">
          <button type="button" class="btn" autofocus data-testid="workspace-delete-cancel" @click="leave()">{{ t('workspaces.form.cancel') }}</button>
          <ApproveButton own class="btn btn-danger" :aria-disabled="busy" data-testid="workspace-delete-ok" @approve="remove()">{{ t('workspaces.delete.ok') }}</ApproveButton>
        </div>
      </template>
    </div>
  </ModalDialog>
</template>
