<script setup lang="ts">
// The question "which system is this host?" (registry.ts; the commands are in src-tauri/src/registry.rs). It never
// opens by itself: the user opens it from the notification of a new host or from the knowledge-base view.
//
// One form with one group of radio buttons (forms/forms: a few exclusive options are radio buttons, all visible):
//   - attach to a system the organisation's server knows for this machine (one option per candidate, with what makes
//     the choice possible: prefix, system groups, the hosts the server takes for the same machine and who saw them last, a
//     warning when another system uses the prefix, a mark when this workstation has the system already and one when
//     this host is in it already);
//   - name a new system (name, prefix, system groups: TokenField.vue);
//   - assign to a system this workstation already has (not one the host is in).
// A host may be in several systems. For a host that has systems already the same dialog adds one more: the title
// says so, the systems it is in are named, and the button that leaves is "Cancel" (nothing waits).
// Nothing is chosen in advance when there is more than one option; with one option (no server, no local system) the
// form is that option. "Decide later", Escape and a close request leave the host without a system: it stays in the
// knowledge-base view under "Without a system". The server is asked in the background and the local choices
// work meanwhile; in the standalone work mode there is no server and nothing here mentions one.
//
// After an attach the same dialog shows what it did (ui-components/dialog: one dialog, a second step with the
// keyboard on its heading): what was created, what differs, what was imported, and the secrets found in the imported
// description as rule, type and fact key. A value is never shown: the application does not send one.
import { computed, nextTick, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, type ApiError } from '../api'
import type { AttachReport, Candidate, CandidateHost } from '../kb-api'
import { cloneGroups, listNames } from '../clones'
import { kbErrorText, shortId, when } from '../kb-text'
import { announcePlacement, AREA_RULE, areasProblem, askServer, assignHost, attachHost, closeHostDialog, createSystem, hostName, knownAreas, MAX_AREAS, registry, serverMode, showInKb, writeArea } from '../registry'
import FormField from './ui/FormField.vue'
import { systemOption } from '../system-place'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'
import StatusBadge from './ui/StatusBadge.vue'
import TagList from './ui/TagList.vue'
import TokenField from './ui/TokenField.vue'

const { t, te, locale } = useI18n()
// The dialog of this opening (the parent keys the component by it), so nothing here reads a dialog that has closed.
const d = registry.dialog!
const host = computed(() => d.host)
const name = computed(() => hostName(host.value))
/** The keys this host shares with other hosts under another machine name, by kind (a clone; job-20x). */
const clones = computed(() => cloneGroups(d.duplicates))
const form = ref<HTMLFormElement | null>(null)
const reportHeading = ref<HTMLElement | null>(null)

const candidates = computed<Candidate[]>(() => (d.lookup?.state === 'known' ? d.lookup.systems : []))
/** The systems of this workstation the host is in already (a host is listed under each of its systems). */
const placedIn = computed(() => (d.systems ?? []).filter((s) => s.hosts.some((h) => h.host_id === d.host.host_id)))
const hasSystems = computed(() => placedIn.value.length > 0)
/** The systems it can be assigned to: those it is not in. */
const localSystems = computed(() => (d.systems ?? []).filter((s) => !placedIn.value.includes(s)))
/** The radio values on offer: `attach:<system id>`, `new`, `existing`. */
const options = computed(() => [...candidates.value.map((c) => `attach:${c.system_id}`), 'new', ...(localSystems.value.length ? ['existing'] : [])])
const single = computed(() => options.value.length === 1)
/** The choices are shown once the workstation's own systems are read (a moment): until then "name a new system" would
 *  look like the only choice and take the keyboard. The server's answer may come later; its options then join in. */
const ready = computed(() => d.systems !== null)

const choice = ref<string | null>(null)
const fields = reactive({ name: '', prefix: '', areas: [] as string[], system: '' })
const areaField = ref<InstanceType<typeof TokenField> | null>(null)
const errors = reactive({ choice: '', name: '', prefix: '', area: '', system: '' })
const problem = ref<ApiError | null>(null)
const problemEl = ref<HTMLElement | null>(null)
const busy = ref(false)
const report = ref<AttachReport | null>(null)

// With one option there is nothing to choose; an option that is no longer offered is not chosen.
watch(
  options,
  (now) => {
    if (now.length === 1) choice.value = now[0]
    else if (choice.value && !now.includes(choice.value)) choice.value = null
  },
  { immediate: true },
)
// The choices appear after the dialog opened, so `autofocus` alone does not place the keyboard: it goes to the first
// choice (the name field when it is the only one), unless the keyboard is already among the choices.
watch(
  ready,
  async (now) => {
    if (!now) return
    await nextTick()
    const f = form.value
    if (!f || f.querySelector('.host-choices')?.contains(document.activeElement)) return
    f.querySelector<HTMLElement>('.host-choices [autofocus]')?.focus()
  },
  { immediate: true },
)
watch(choice, () => {
  errors.choice = ''
  problem.value = null
})
watch(
  () => localSystems.value.length,
  () => {
    if (!fields.system && localSystems.value.length === 1) fields.system = localSystems.value[0].id
  },
)

const candidateName = (c: Candidate) => c.name ?? t('registry.dialog.candidate.unnamed', { id: shortId(c.system_id) })
const candidateHostName = (h: CandidateHost) => h.machine_name ?? t('registry.dialog.candidate.hostUnnamed', { id: shortId(h.host_id) })

/** When and by whom the server saw a candidate's host last, with only the parts it knows. */
function lastSeen(h: CandidateHost): string {
  if (!h.last_seen_at) return t('registry.dialog.candidate.seenNever')
  const time = when(h.last_seen_at)
  if (h.last_seen_by_user && h.last_seen_by_device) return t('registry.dialog.candidate.seenByOn', { time, user: h.last_seen_by_user, device: shortId(h.last_seen_by_device) })
  if (h.last_seen_by_user) return t('registry.dialog.candidate.seenBy', { time, user: h.last_seen_by_user })
  return t('registry.dialog.candidate.seen', { time })
}

const submitLabel = computed(() => {
  if (busy.value) return t(choice.value?.startsWith('attach:') ? 'registry.dialog.submit.attaching' : 'registry.dialog.submit.saving')
  if (choice.value?.startsWith('attach:')) return t('registry.dialog.submit.attach')
  if (choice.value === 'new') return t('registry.dialog.submit.create')
  return t('registry.dialog.submit.assign')
})

const PREFIX = /^[a-z][a-z0-9]{1,11}$/

/** A detected secret's kind in words; a kind this window does not know (a newer core's) as it is. */
const secretKind = (kind: string) => (te(`registry.report.secrets.kinds.${kind}`) ? t(`registry.report.secrets.kinds.${kind}`) : kind)

/** The rules of the registry (partnerit-systems), checked here so that the user hears about them before the application. */
function validate(): boolean {
  errors.choice = errors.name = errors.prefix = errors.area = errors.system = ''
  if (!choice.value) {
    errors.choice = t('registry.dialog.error.choice')
    return false
  }
  if (choice.value === 'new') {
    const n = fields.name.trim()
    if (!n) errors.name = t('registry.dialog.error.nameRequired')
    else if ([...n].length > 100) errors.name = t('registry.dialog.error.nameLong')
    if (!PREFIX.test(fields.prefix.trim())) errors.prefix = t('registry.dialog.error.prefix')
    errors.area = areaError()
  }
  if (choice.value === 'existing' && !fields.system) errors.system = t('registry.dialog.error.system')
  return !(errors.name || errors.prefix || errors.area || errors.system)
}

/** The error of the system groups, again on every change, so a marked group is explained at once. */
function areaError(): string {
  const problem = areasProblem(fields.areas)
  return problem ? t(`registry.dialog.error.${problem}`, { max: MAX_AREAS }) : ''
}
watch(() => [...fields.areas], () => (errors.area = areaError()))

/** After a refusal the keyboard is on the first field that needs a correction. */
async function focusFirstInvalid(): Promise<void> {
  await nextTick()
  const el = form.value?.querySelector<HTMLElement>('[aria-invalid=true]') ?? (errors.choice ? form.value?.querySelector<HTMLElement>('input[name=host-choice]') : null)
  el?.focus()
}

/** A refusal of the application that names a field is shown at that field, in the user's language (the English
 *  `detail` of the application is not shown). */
function placeError(e: ApiError): boolean {
  if (e.code === 'registry_prefix_taken' && choice.value === 'new') {
    errors.prefix = t('registry.dialog.error.prefixTaken', { prefix: String(e.data?.prefix ?? fields.prefix) })
    return true
  }
  if (e.code === 'registry_prefix_reserved' && choice.value === 'new') {
    errors.prefix = kbErrorText(t, te, e)
    return true
  }
  if (e.code !== 'registry_invalid' || choice.value !== 'new') return false
  const field = e.data?.field
  const secret = /secret/i.test(String(e.data?.detail ?? ''))
  if (field === 'system name') errors.name = t(secret ? 'registry.dialog.error.nameSecret' : 'registry.dialog.error.nameRefused')
  else if (field === 'prefix') errors.prefix = t('registry.dialog.error.prefix')
  else if (field === 'area identifier' || field === 'areas') errors.area = t(field === 'areas' ? 'registry.dialog.error.areasMany' : 'registry.dialog.error.area', { max: MAX_AREAS })
  else return false
  return true
}

async function submit(): Promise<void> {
  if (busy.value) return
  problem.value = null
  if (choice.value === 'new') areaField.value?.commit()
  if (!validate()) {
    await focusFirstInvalid()
    return
  }
  const picked = choice.value!
  const who = { ...host.value }
  busy.value = true
  try {
    if (picked.startsWith('attach:')) {
      report.value = await attachHost(picked.slice('attach:'.length))
      await nextTick()
      reportHeading.value?.focus()
    } else {
      const placement = picked === 'new' ? await createSystem(fields.name.trim(), fields.prefix.trim(), [...fields.areas]) : await assignHost(fields.system)
      closeHostDialog()
      announcePlacement(who, placement)
    }
  } catch (e) {
    const error = asApiError(e)
    busy.value = false
    if (placeError(error)) {
      await focusFirstInvalid()
      return
    }
    // A refusal that no field explains: the message is announced (role=alert) and brought into view; the keyboard
    // stays where it was, on the button that sent the choice.
    problem.value = error
    await nextTick()
    problemEl.value?.scrollIntoView({ block: 'nearest' })
    return
  }
  busy.value = false
}

/** "Decide later", Escape, a close request. While the application works on the choice the dialog stays. */
function later(): void {
  if (!busy.value) closeHostDialog()
}

function openSystem(): void {
  const id = report.value!.system.id
  closeHostDialog()
  showInKb({ kind: 'system', id })
}

// ---- the report of an attach

const notImported = computed(() => (report.value ? report.value.import.facts_rejected.length + report.value.unreadable_values : 0))
const differs = computed(() => (report.value?.differs ?? []).map((f) => t(`registry.report.field.${f}`)).join(', '))
const rejected = computed(() => (report.value ? [...report.value.import.facts_rejected, ...report.value.import.notes_rejected] : []))
</script>

<template>
  <ModalDialog labelledby="host-dialog-title" wide @cancel="later" @dismissed="later">
    <form
      v-if="!report"
      ref="form"
      class="modal-body"
      novalidate
      data-testid="host-dialog"
      :data-host="host.host_id"
      :data-lookup="serverMode() ? (d.looking ? 'looking' : (d.lookup?.state ?? 'none')) : 'local'"
      :data-busy="busy"
      @submit.prevent="submit"
    >
      <div class="modal-head">
        <Icon name="server" />
        <h2 id="host-dialog-title" data-testid="host-dialog-title">{{ t(hasSystems ? 'registry.dialog.titleMore' : 'registry.dialog.title', { host: name }) }}</h2>
      </div>
      <dl class="facts" data-testid="host-dialog-ident" :data-systems="placedIn.length">
        <template v-if="hasSystems">
          <dt>{{ t('registry.dialog.inSystems') }}</dt>
          <dd data-testid="host-dialog-systems">{{ placedIn.map((s) => s.name).join(', ') }}</dd>
        </template>
        <template v-if="host.machine_name && host.address">
          <dt>{{ t('registry.host.address') }}</dt>
          <dd><code>{{ host.address }}</code></dd>
        </template>
        <dt>{{ t('registry.host.id') }}</dt>
        <dd><code :title="host.host_id">{{ shortId(host.host_id) }}</code></dd>
        <!-- A clone is marked as in the Systems view: the same icon and the same sentences, without links (a modal
             question does not lead elsewhere). -->
        <template v-if="clones.length">
          <dt class="kb-clones-term"><Icon name="copy" class="kb-clone-mark" />{{ t('kb.clones.title') }}</dt>
          <dd class="kb-clones" data-testid="host-dialog-clones" :data-count="d.duplicates.length">
            <p v-for="g in clones" :key="g.clause" :data-clause="g.clause">{{ t(`kb.clones.${g.clause}`, { hosts: listNames(locale, g.hosts.map((x) => x.name)) }) }}</p>
            <p class="field-hint">{{ t('kb.clones.hint') }}</p>
          </dd>
        </template>
      </dl>
      <ScrollArea :label="t('registry.dialog.choices')">
        <!-- What the organisation's server says. Not in the standalone work mode: there is no server to speak of. -->
        <template v-if="serverMode()">
          <LoadingState v-if="d.looking" class="host-lookup" :label="t('registry.dialog.lookup.asking')" :text="t('registry.dialog.lookup.asking')" />
          <p v-else-if="d.lookup?.state === 'known'" class="message" data-tone="info" data-testid="host-lookup-known">
            <Icon name="cloudCheck" /><span>{{ t('registry.dialog.lookup.known') }}</span>
          </p>
          <p v-else-if="d.lookup?.state === 'unknown'" class="quiet-note" data-testid="host-lookup-unknown">
            <Icon name="cloud" /><span>{{ t('registry.dialog.lookup.unknown') }}</span>
          </p>
          <div v-else-if="d.lookup?.state === 'not_known_now'" class="message" data-tone="warning" data-testid="host-lookup-offline">
            <Icon name="cloudOff" />
            <div class="stack">
              <span>{{ t('registry.dialog.lookup.notNow') }}</span>
              <span class="actions">
                <button type="button" class="btn btn-sm" data-testid="host-lookup-again" @click="askServer()"><Icon name="refresh" />{{ t('registry.dialog.lookup.again') }}</button>
              </span>
            </div>
          </div>
        </template>

        <LoadingState v-if="!ready" :label="t('common.loading')" />
        <fieldset v-else class="host-choices" :aria-describedby="errors.choice ? 'host-choice-error' : undefined">
          <legend :class="{ 'visually-hidden': single }">{{ t('registry.dialog.legend') }}</legend>

          <div
            v-for="(c, i) in candidates"
            :key="c.system_id"
            class="host-choice"
            :data-checked="choice === `attach:${c.system_id}`"
            data-testid="host-candidate"
            :data-system="c.system_id"
            :data-collision="c.collision"
            :data-local="c.local"
            :data-placed="Boolean(c.placed)"
          >
            <label class="choice">
              <input v-model="choice" type="radio" name="host-choice" :value="`attach:${c.system_id}`" :autofocus="i === 0" :aria-describedby="`host-candidate-${i}`" :data-testid="`host-choice-attach-${i}`" />
              <span>{{ t('registry.dialog.attach', { system: candidateName(c) }) }}</span>
            </label>
            <div :id="`host-candidate-${i}`" class="host-choice-body">
              <div class="entry-line">
                <StatusBadge v-if="c.placed" tone="info" icon="check" data-testid="host-candidate-placed">{{ t('registry.dialog.candidate.placed') }}</StatusBadge>
                <StatusBadge v-else-if="c.local" icon="check" data-testid="host-candidate-local">{{ t('registry.dialog.candidate.local') }}</StatusBadge>
                <span v-if="c.prefix" class="muted">{{ t('registry.system.prefix') }} <code>{{ c.prefix }}</code></span>
                <div v-if="c.areas?.length" class="entry-tags"><span class="muted">{{ t(c.areas.length > 1 ? 'registry.system.areas' : 'registry.system.area') }}</span> <TagList :values="c.areas" :label="t(c.areas.length > 1 ? 'registry.system.areas' : 'registry.system.area')" testid="host-candidate-areas" /></div>
              </div>
              <p v-if="c.collision" class="message" data-tone="warning" data-testid="host-candidate-collision">
                <Icon name="alert" /><span>{{ t('registry.dialog.candidate.collision', { prefix: c.prefix ?? '' }) }}</span>
              </p>
              <p v-if="c.placed" class="field-hint" data-testid="host-candidate-placed-hint">{{ t('registry.dialog.candidate.placedHint') }}</p>
              <p class="field-hint">{{ t('registry.dialog.candidate.hosts') }}</p>
              <ul class="host-candidate-hosts">
                <li v-for="h in c.hosts" :key="h.host_id" data-testid="host-candidate-host">
                  <strong>{{ candidateHostName(h) }}</strong>
                  <span v-if="h.same_machine_name === false" class="host-differs"><Icon name="alert" />{{ t('registry.dialog.candidate.otherName') }}</span>
                  <span class="muted">{{ lastSeen(h) }}</span>
                </li>
              </ul>
            </div>
          </div>

          <div class="host-choice" :data-checked="choice === 'new'" :data-single="single">
            <label v-if="!single" class="choice">
              <input v-model="choice" type="radio" name="host-choice" value="new" :autofocus="!candidates.length" data-testid="host-choice-new" />
              <span>{{ t('registry.dialog.new') }}</span>
            </label>
            <div v-show="choice === 'new'" class="host-choice-body host-new" data-testid="host-new-fields">
              <p v-if="single" class="field-hint">{{ t('registry.dialog.newOnly') }}</p>
              <FormField id="host-system-name" :label="t('registry.dialog.field.name')" :hint="t('registry.dialog.field.nameHint')" :error="errors.name" error-testid="host-name-error">
                <template #default="{ describedby, invalid }">
                  <input
                    id="host-system-name"
                    v-model="fields.name"
                    name="system-name"
                    type="text"
                    class="input"
                    required
                    maxlength="100"
                    autocomplete="off"
                    :autofocus="single"
                    :aria-describedby="describedby"
                    :aria-invalid="invalid"
                    data-testid="host-system-name"
                    @input="errors.name = ''"
                  />
                </template>
              </FormField>
              <FormField id="host-system-prefix" :label="t('registry.dialog.field.prefix')" :hint="t('registry.dialog.field.prefixHint')" :error="errors.prefix" error-testid="host-prefix-error">
                <template #default="{ describedby, invalid }">
                  <input
                    id="host-system-prefix"
                    v-model="fields.prefix"
                    name="system-prefix"
                    type="text"
                    class="input mono"
                    required
                    maxlength="12"
                    autocomplete="off"
                    autocapitalize="none"
                    autocorrect="off"
                    spellcheck="false"
                    :aria-describedby="describedby"
                    :aria-invalid="invalid"
                    data-testid="host-system-prefix"
                    @input="errors.prefix = ''"
                  />
                </template>
              </FormField>
              <FormField id="host-system-area" :label="t('registry.dialog.field.area')" optional :hint="t('registry.dialog.field.areaHint')" :error="errors.area" error-testid="host-area-error">
                <template #default="{ describedby, invalid }">
                  <TokenField id="host-system-area" ref="areaField" v-model="fields.areas" :label="t('registry.dialog.field.area')" :suggestions="knownAreas()" :rule="AREA_RULE" :max="MAX_AREAS" :normalize="writeArea" name="system-area" :describedby="describedby" :invalid="invalid" testid="host-system-area" />
                </template>
              </FormField>
            </div>
          </div>

          <div v-if="localSystems.length" class="host-choice" :data-checked="choice === 'existing'">
            <label class="choice">
              <input v-model="choice" type="radio" name="host-choice" value="existing" data-testid="host-choice-existing" />
              <span>{{ t('registry.dialog.existing') }}</span>
            </label>
            <div v-show="choice === 'existing'" class="host-choice-body">
              <FormField id="host-system-existing" :label="t('registry.dialog.field.system')" :error="errors.system" error-testid="host-system-error">
                <template #default="{ describedby, invalid }">
                  <span class="select-wrap">
                    <select
                      id="host-system-existing"
                      v-model="fields.system"
                      name="system"
                      class="input"
                      :aria-describedby="describedby"
                      :aria-invalid="invalid"
                      data-testid="host-system-existing"
                      @change="errors.system = ''"
                    >
                      <option value="" disabled>{{ t('registry.dialog.field.systemChoose') }}</option>
                      <option v-for="s in localSystems" :key="s.id" :value="s.id">{{ systemOption(t, s) }}</option>
                    </select>
                    <Icon name="chevronDown" />
                  </span>
                </template>
              </FormField>
            </div>
          </div>
        </fieldset>
        <p v-if="errors.choice" id="host-choice-error" class="field-error" role="alert" data-testid="host-choice-error"><Icon name="alert" /><span>{{ errors.choice }}</span></p>
        <p v-if="problem" ref="problemEl" class="message" data-tone="danger" role="alert" data-testid="host-dialog-problem">
          <Icon name="alert" /><span>{{ kbErrorText(t, te, problem) }}</span>
        </p>
      </ScrollArea>
      <p v-if="!hasSystems" id="host-later-hint" class="field-hint">{{ t('registry.dialog.laterHint') }}</p>
      <div class="actions">
        <button type="button" class="btn" :aria-disabled="busy" :aria-describedby="hasSystems ? undefined : 'host-later-hint'" data-testid="host-later" @click="later()">
          {{ hasSystems ? t('registry.dialog.cancel') : t('registry.dialog.later') }}
        </button>
        <button type="submit" class="btn btn-primary" :aria-disabled="busy" data-testid="host-submit">
          <progress v-if="busy" class="spinner" :aria-label="t('common.loading')"></progress>{{ submitLabel }}
        </button>
      </div>
    </form>

    <div v-else class="modal-body" data-testid="attach-report" :data-system="report.system.id" :data-created="report.created">
      <div class="modal-head">
        <Icon name="check" />
        <h2 id="host-dialog-title" ref="reportHeading" tabindex="-1" data-testid="attach-report-title">{{ t('registry.report.title', { host: name, system: report.system.name }) }}</h2>
      </div>
      <ScrollArea :label="t('registry.report.label')">
        <p data-testid="attach-report-created">{{ t(report.created ? 'registry.report.created' : 'registry.report.existing') }}</p>
        <p v-if="report.differs.length" class="message" data-tone="warning" data-testid="attach-report-differs">
          <Icon name="alert" /><span>{{ t('registry.report.differs', { fields: differs }) }}</span>
        </p>
        <section class="stack" aria-labelledby="attach-imported-title">
          <h3 id="attach-imported-title">{{ t('registry.report.imported') }}</h3>
          <dl class="facts report-counts" data-testid="attach-report-counts">
            <dt>{{ t('registry.report.factsAdded') }}</dt>
            <dd>{{ report.import.facts_added }}</dd>
            <template v-if="report.import.facts_known">
              <dt>{{ t('registry.report.factsKnown') }}</dt>
              <dd>{{ report.import.facts_known }}</dd>
            </template>
            <template v-if="report.import.facts_older">
              <dt>{{ t('registry.report.factsOlder') }}</dt>
              <dd>{{ report.import.facts_older }}</dd>
            </template>
            <template v-if="notImported">
              <dt>{{ t('registry.report.factsRejected') }}</dt>
              <dd>{{ notImported }}</dd>
            </template>
            <dt>{{ t('registry.report.notesAdded') }}</dt>
            <dd>{{ report.import.notes_added }}</dd>
            <template v-if="report.import.notes_known">
              <dt>{{ t('registry.report.notesKnown') }}</dt>
              <dd>{{ report.import.notes_known }}</dd>
            </template>
            <template v-if="report.import.notes_rejected.length">
              <dt>{{ t('registry.report.notesRejected') }}</dt>
              <dd>{{ report.import.notes_rejected.length }}</dd>
            </template>
            <template v-if="report.import.truncated_values">
              <dt>{{ t('registry.report.truncated') }}</dt>
              <dd>{{ report.import.truncated_values }}</dd>
            </template>
            <dt>{{ t('registry.report.matched') }}</dt>
            <dd>{{ report.matched_hosts.length }}</dd>
          </dl>
        </section>
        <section v-if="report.import.secrets.length" class="report-secrets" aria-labelledby="attach-secrets-title" data-testid="attach-report-secrets">
          <h3 id="attach-secrets-title"><Icon name="key" />{{ t('registry.report.secrets.title', { n: report.import.secrets.length }) }}</h3>
          <p>{{ t('registry.report.secrets.text') }}</p>
          <div class="kb-table-wrap" tabindex="0" role="region" :aria-label="t('registry.report.secrets.label')">
            <table class="kb-table">
              <thead>
                <tr>
                  <th scope="col">{{ t('registry.report.secrets.rule') }}</th>
                  <th scope="col">{{ t('registry.report.secrets.kind') }}</th>
                  <th scope="col">{{ t('registry.report.secrets.key') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(s, i) in report.import.secrets" :key="i" data-testid="attach-secret" :data-rule="s.rule">
                  <td><code>{{ s.rule }}</code></td>
                  <td>{{ secretKind(s.kind) }}</td>
                  <td><code v-if="s.key">{{ s.key }}</code><span v-else class="muted">{{ t('registry.report.secrets.noKey') }}</span></td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
        <details v-if="rejected.length" class="report-details" data-testid="attach-report-rejected">
          <summary>{{ t('registry.report.rejected', { n: rejected.length }) }}</summary>
          <ul class="report-list">
            <li v-for="r in rejected" :key="r.id"><code>{{ r.id }}</code> <span class="muted">{{ r.reason }}</span></li>
          </ul>
        </details>
        <section class="stack" aria-labelledby="attach-documents-title">
          <h3 id="attach-documents-title">{{ t('registry.report.documents') }}</h3>
          <ul class="report-list" data-testid="attach-report-documents">
            <li>
              {{ t(report.system_document.changed ? 'registry.report.documentSystem' : 'registry.report.documentSystemSame') }}
              <code class="wrap-anywhere">{{ report.system_document.path }}</code>
            </li>
            <li>
              {{ t(report.host_document.changed ? 'registry.report.documentHost' : 'registry.report.documentHostSame') }}
              <code class="wrap-anywhere">{{ report.host_document.path }}</code>
            </li>
          </ul>
        </section>
      </ScrollArea>
      <div class="actions">
        <button type="button" class="btn" data-testid="attach-report-close" @click="closeHostDialog()">{{ t('registry.report.close') }}</button>
        <button type="button" class="btn btn-primary" data-testid="attach-report-open" @click="openSystem()">{{ t('registry.report.open') }}</button>
      </div>
    </div>
  </ModalDialog>
</template>
