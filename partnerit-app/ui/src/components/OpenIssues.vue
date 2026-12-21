<script setup lang="ts">
// The open issues of the system or the host whose page is shown (KbView.vue): how many, the most urgent ones, and the
// ways on: one of them, all of them in the Issues view narrowed to this page, and a new one with the place filled in.
//
// A host's list has every issue that names the host, from each of its systems, so each row says its system. Issues of the
// system that name no host are not mixed in: one link opens them. A linked core too old for issues (its welcome does not
// list `issues_list`, or it answers `unknown_command`) gets the part's heading and one line that says so, with the
// core's update (CoreTooOld.vue, job-q38c), instead of a list it cannot fill.
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, type ApiError } from '../api'
import { activeCore, coreSupports } from '../cores'
import { issueErrorText, placeWord } from '../issue-text'
import { issueKey, issuesChanged, newIssue, targetKey } from '../issues'
import { issuesApi, type IssuesAnswer } from '../issues-api'
import { kb, systemRow } from '../kb'
import type { HostRow, SystemRow } from '../kb-api'
import { showIssue, showIssues } from '../panels'
import CoreTooOld from './CoreTooOld.vue'
import IssueLine from './IssueLine.vue'
import Icon from './ui/Icon.vue'

const props = defineProps<{ system?: SystemRow; host?: HostRow }>()
const { t, te } = useI18n()
const FIRST = 5
const answer = ref<IssuesAnswer | null>(null)
const problem = ref<ApiError | null>(null)
const absent = ref(false)
const core = computed(() => activeCore())
/** The core in use cannot list issues: it is older than them. */
const tooOld = computed(() => absent.value || !coreSupports(core.value, 'issues_list'))
let alive = true
let generation = 0

async function read(): Promise<void> {
  if (tooOld.value) return
  const mine = ++generation
  try {
    const got = await issuesApi.list(props.system ? { target: { kind: 'system', id: props.system.id }, limit: 100 } : { host: props.host!.host_id, limit: 100 })
    if (!alive || mine !== generation) return
    answer.value = got
    problem.value = null
  } catch (e) {
    if (!alive || mine !== generation) return
    const error = asApiError(e)
    if (error.code === 'unknown_command') absent.value = true
    else problem.value = error
  }
}
// The component is keyed by the item; the view may be closed while something changes.
watch([() => kb.open, issuesChanged, tooOld], ([open]) => open && void read(), { immediate: true })
onBeforeUnmount(() => (alive = false))

const total = computed(() => answer.value?.total ?? 0)
const systems = computed(() => (props.host?.system_ids ?? []).flatMap((id) => systemRow(id) ?? []))
/** Where a new issue of this page belongs: the system, or the one system of the host; the person chooses among several. */
const target = computed(() => {
  if (props.system) return `system:${props.system.id}`
  const ids = props.host!.system_ids
  return !ids.length ? 'general' : ids.length === 1 ? `system:${ids[0]}` : kb.via && ids.includes(kb.via) ? `system:${kb.via}` : ''
})
const create = () => newIssue({ ...(target.value ? { target: target.value } : {}), host: props.host?.host_id ?? '' })
const showAll = () => showIssues(props.system ? { target: `system:${props.system.id}` } : { host: props.host!.host_id })
</script>

<template>
  <section v-if="tooOld" class="kb-part" aria-labelledby="kb-issues-title" data-testid="kb-issues" data-too-old="true">
    <div class="kb-part-head">
      <h4 id="kb-issues-title" class="kb-section-title">{{ t('issues.part.title') }}</h4>
    </div>
    <CoreTooOld v-if="core" :core="core" />
  </section>
  <section v-else class="kb-part" aria-labelledby="kb-issues-title" data-testid="kb-issues" :data-count="answer ? total : undefined">
    <div class="kb-part-head">
      <h4 id="kb-issues-title" class="kb-section-title">{{ t('issues.part.title') }} <span v-if="answer" class="muted">{{ total }}</span></h4>
      <span class="actions">
        <button v-if="total" type="button" class="btn btn-sm" data-testid="kb-issues-show" @click="showAll()">{{ t('issues.part.show') }}</button>
        <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="kb-issue-new" @click="create()"><Icon name="plus" />{{ t('issues.new') }}</button>
      </span>
    </div>
    <p v-if="problem" class="message" data-tone="warning" data-testid="kb-issues-problem"><Icon name="alert" /><span>{{ issueErrorText(t, te, problem) }}</span></p>
    <template v-if="answer">
      <p v-for="f in answer.failed" :key="targetKey(f.db.target)" class="message" data-tone="warning" data-testid="kb-issues-failed"><Icon name="alert" /><span>{{ placeWord(t, f.db) }}: {{ issueErrorText(t, te, f.error) }}</span></p>
      <p v-if="!total && !answer.failed.length" class="field-hint" data-testid="kb-issues-none">{{ t('issues.part.none') }}</p>
      <ul v-else class="issue-rows kb-issue-rows">
        <li v-for="r in answer.issues.slice(0, FIRST)" :key="issueKey(r)">
          <button type="button" class="issue-row" data-testid="kb-issue" :data-id="r.id" @click="showIssue(r)"><IssueLine :issue="r" :no-system="Boolean(system)" :no-host="Boolean(host)" /></button>
        </li>
      </ul>
      <button v-if="total > FIRST" type="button" class="btn btn-sm btn-quiet kb-more" data-testid="kb-issues-all" @click="showAll()">{{ t('issues.part.all', { n: total }) }}</button>
    </template>
    <p v-if="host && systems.length" class="kb-issue-links">
      <button v-for="s in systems" :key="s.id" type="button" class="btn-link" data-testid="kb-issues-no-host" :data-system="s.id" @click="showIssues({ target: `system:${s.id}`, host: 'none' })">{{ t('issues.part.noHost', { system: s.name }) }}</button>
    </p>
  </section>
</template>
