<script setup lang="ts">
// One issue beside the list (IssuesView.vue): what it is and where it belongs, what can be done with it, its texts, what
// it waits for and what waits for it, and the conversation under it.
//
// Every text may come from an agent: it is shown as plain text with its line breaks, never as markup, and nothing in it
// becomes a link or a picture. The main action is "Give to an agent", which opens the dialog that starts one; the rest is
// what a person does to an issue by hand. Closing asks for a reason (IssueClose.vue), everything else happens at once and
// can be changed back.
import { computed, nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError } from '../api'
import { actorWord, hostWord, issueErrorText, markOf, placeWord, priorityMark, priorityWord, stateIcon, stateWord, typeWord } from '../issue-text'
import { issueKey, issues, loadIssue, newIssue, openIssueDialog, targetKey, tookChange, type IssueRefOf } from '../issues'
import { issuesApi, SETTABLE, type DepRef, type IssueDetail } from '../issues-api'
import { when } from '../kb-text'
import { hostRow, systemRow } from '../kb'
import { announce } from '../notify'
import { giveToAgent } from '../panels'
import { showInKb } from '../registry'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import RowMenu, { type RowAction } from './ui/RowMenu.vue'
import StatusBadge from './ui/StatusBadge.vue'

const emit = defineEmits<{ back: []; show: [issue: IssueRefOf] }>()
const { t, te } = useI18n()
const root = ref<HTMLElement | null>(null)
const heading = ref<HTMLElement | null>(null)
const busy = ref(false)
const problem = ref<string | null>(null)
const copied = ref(false)

// The component is keyed by the issue, so what it names stays the same for its whole life.
const of: IssueRefOf = { target: { ...issues.selected!.target }, id: issues.selected!.id }
const issue = computed(() => (issues.detail?.id === of.id ? issues.detail : null))
const closed = computed(() => issue.value?.status === 'closed')
const mark = computed(() => (issue.value ? markOf(issue.value) : null))
const TONE: Record<string, 'info' | 'warning' | 'success'> = { in_progress: 'info', blocked: 'warning', closed: 'success' }
const texts = computed(() => (issue.value ? (['description', 'acceptance', 'design', 'notes'] as const).flatMap((k) => (issue.value![k]?.trim() ? [{ key: k, text: issue.value![k]! }] : [])) : []))
/** The issues of the same database that this one is tied to: its parent, what it waits for, what it holds up. */
const BLOCKING = ['blocks', 'conditional-blocks', 'waits-for']
const relations = computed(() => {
  const i = issue.value
  if (!i) return []
  const child = (d: DepRef) => d.kind === 'parent-child'
  const blocks = (d: DepRef) => BLOCKING.includes(d.kind)
  return [
    { id: 'parent', rows: i.dependencies.filter(child) },
    { id: 'waits', rows: i.dependencies.filter(blocks) },
    { id: 'children', rows: i.dependents.filter(child) },
    { id: 'holds', rows: i.dependents.filter(blocks) },
    { id: 'related', rows: [...i.dependencies, ...i.dependents].filter((d) => !child(d) && !blocks(d)) },
  ].filter((g) => g.rows.length)
})

defineExpose({ focus: () => heading.value?.focus() })

async function run(work: () => Promise<IssueDetail>, done: string): Promise<void> {
  if (busy.value) return
  busy.value = true
  problem.value = null
  try {
    tookChange(await work())
    announce(done)
  } catch (e) {
    problem.value = issueErrorText(t, te, asApiError(e))
  } finally {
    busy.value = false
  }
}

const setStatus = (status: (typeof SETTABLE)[number]) => void run(() => issuesApi.update(of.target, of.id, { status }), t('issues.done.status', { state: stateWord(t, te, status) }))
async function reopen(): Promise<void> {
  await run(() => issuesApi.reopen(of.target, of.id), t('issues.done.reopened'))
  // The pressed button is gone with the closed state.
  await nextTick()
  if (document.activeElement === document.body) heading.value?.focus()
}
async function copyId(): Promise<void> {
  try {
    await navigator.clipboard.writeText(of.id)
    copied.value = true
    announce(t('common.copied'))
    setTimeout(() => (copied.value = false), 2000)
  } catch {
    announce(t('common.copyFailed'))
  }
}

const actions = computed<RowAction[]>(() => {
  const i = issue.value
  if (!i || closed.value) return []
  return [
    ...SETTABLE.filter((s) => s !== i.status).map((s) => ({ label: t(`issues.set.${s}`), icon: stateIcon(s), testid: `issue-set-${s}`, run: () => setStatus(s) })),
    { label: t('issues.addInside'), icon: 'plus' as const, testid: 'issue-add-inside', dialog: true, apart: true, run: () => newIssue({ target: targetKey(i.target), parent: i.id, host: i.host?.host_id ?? '' }) },
  ]
})

// ---- the comment: kept by its issue, so a look at another issue does not lose it

const comment = computed({
  get: () => issues.comments[issueKey(of)] ?? '',
  set: (v: string) => {
    if (v) issues.comments[issueKey(of)] = v
    else delete issues.comments[issueKey(of)]
  },
})
const commentError = ref<string | null>(null)
async function addComment(): Promise<void> {
  commentError.value = comment.value.trim() ? null : t('issues.comment.required')
  if (commentError.value) return root.value?.querySelector<HTMLElement>('#issue-comment')?.focus()
  if (busy.value) return
  busy.value = true
  try {
    tookChange(await issuesApi.comment(of.target, of.id, comment.value))
    comment.value = ''
    announce(t('issues.comment.added'))
  } catch (e) {
    commentError.value = issueErrorText(t, te, asApiError(e))
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <section ref="root" class="issue-detail" aria-labelledby="issue-title" data-testid="issue-detail" :data-id="of.id" :data-status="issue?.status">
    <div class="issue-detail-top">
      <button type="button" class="btn btn-sm btn-quiet issue-back" data-testid="issue-back" @click="emit('back')"><Icon name="chevronLeft" />{{ t('issues.detail.back') }}</button>
      <span class="issue-id-line">
        <code data-testid="issue-id">{{ of.id }}</code>
        <button type="button" class="btn btn-sm btn-quiet" data-testid="issue-copy" :aria-label="t('issues.detail.copyId', { id: of.id })" @click="copyId()"><Icon :name="copied ? 'check' : 'copy'" />{{ copied ? t('common.copied') : t('common.copy') }}</button>
      </span>
      <button type="button" class="btn btn-sm btn-quiet issue-shut" data-testid="issue-shut" @click="emit('back')"><Icon name="x" />{{ t('issues.detail.shut') }}</button>
    </div>
    <h3 id="issue-title" ref="heading" tabindex="-1" data-testid="issue-detail-title">{{ issue?.title ?? of.id }}</h3>
    <p v-if="issues.detailProblem" class="message" data-tone="danger" data-testid="issue-detail-problem">
      <Icon name="alert" /><span role="alert">{{ issueErrorText(t, te, issues.detailProblem) }}</span>
      <button type="button" class="btn btn-sm" @click="loadIssue()"><Icon name="refresh" />{{ t('issues.readAgain') }}</button>
    </p>
    <LoadingState v-if="!issue && issues.detailLoading" :label="t('common.loading')" />
    <template v-if="issue && mark">
      <div class="issue-facts" data-testid="issue-facts">
        <StatusBadge :tone="TONE[mark.state] ?? 'neutral'" :icon="mark.icon" data-testid="issue-state" :data-state="mark.state">{{ stateWord(t, te, mark.state) }}</StatusBadge>
        <span>{{ priorityMark(issue.priority) }} · {{ priorityWord(t, te, issue.priority) }}</span>
        <span>{{ typeWord(t, te, issue.issue_type) }}</span>
        <span>
          <button v-if="issue.target.kind === 'system' && systemRow(issue.target.id!)" type="button" class="btn-link" data-testid="issue-system" @click="showInKb({ kind: 'system', id: issue.target.id! })">{{ placeWord(t, issue.db) }}</button>
          <span v-else data-testid="issue-system">{{ placeWord(t, issue.db) }}</span>
        </span>
        <span v-if="issue.host">
          <Icon name="server" /><span class="visually-hidden">{{ t('issues.field.host') }}: </span><button v-if="issue.host.host_id && hostRow(issue.host.host_id)" type="button" class="btn-link" data-testid="issue-host" @click="showInKb({ kind: 'host', id: issue.host.host_id })">{{ hostWord(issue.host) }}</button>
          <span v-else data-testid="issue-host">{{ hostWord(issue.host) }}</span>
        </span>
      </div>
      <p class="muted issue-made" data-testid="issue-made" :data-kind="issue.created_by?.kind">
        <Icon v-if="issue.created_by?.kind === 'agent'" name="agent" />
        <span>{{ issue.created_by ? t(issue.created_by.kind === 'agent' ? 'issues.detail.madeByAgent' : 'issues.detail.madeBy', { who: actorWord(t, te, issue.created_by), time: when(issue.created_at) }) : t('issues.detail.made', { time: when(issue.created_at) }) }}<template v-if="issue.updated_at !== issue.created_at">{{ ' ' }}{{ t('issues.detail.changed', { time: when(issue.updated_at) }) }}</template><template v-if="issue.assignee">{{ ' ' }}{{ t('issues.detail.assignee', { who: actorWord(t, te, issue.assignee) }) }}</template></span>
      </p>
      <div class="actions">
        <template v-if="!closed">
          <button type="button" class="btn btn-primary" aria-haspopup="dialog" data-testid="issue-give" @click="giveToAgent(issue)"><Icon name="agent" />{{ t('issues.give') }}</button>
          <button type="button" class="btn" aria-haspopup="dialog" data-testid="issue-edit" @click="openIssueDialog({ kind: 'form', issue, prefill: {} })">{{ t('issues.edit') }}</button>
          <button type="button" class="btn" aria-haspopup="dialog" data-testid="issue-close-open" @click="openIssueDialog({ kind: 'close', issue: { target: issue.target, id: issue.id, title: issue.title } })">{{ t('issues.closing.open') }}</button>
          <RowMenu :of="issue.title" :actions="actions" testid="issue-menu" />
        </template>
        <button v-else type="button" class="btn" :aria-disabled="busy" data-testid="issue-reopen" @click="reopen()"><Icon name="refresh" />{{ t('issues.reopen') }}</button>
      </div>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="issue-problem"><Icon name="alert" /><span>{{ problem }}</span></p>

      <section v-if="closed" class="issue-section" data-testid="issue-closed-because">
        <h4 class="kb-section-title">{{ t('issues.detail.closeReason') }}</h4>
        <p class="issue-text-block">{{ issue.close_reason || t('issues.detail.noReason') }}</p>
      </section>
      <section v-for="x in texts" :key="x.key" class="issue-section" :data-testid="`issue-${x.key}`">
        <h4 class="kb-section-title">{{ t(`issues.field.${x.key}`) }}</h4>
        <p class="issue-text-block">{{ x.text }}</p>
      </section>
      <p v-if="!texts.length" class="field-hint" data-testid="issue-no-text">{{ t('issues.detail.noText') }}</p>
      <p v-if="issue.redacted" class="field-hint issue-made" data-testid="issue-redacted"><Icon name="key" /><span>{{ t('issues.detail.redacted') }}</span></p>

      <section v-for="g in relations" :key="g.id" class="issue-section" :data-testid="`issue-rel-${g.id}`">
        <h4 class="kb-section-title">{{ t(`issues.relation.${g.id}`) }} <span v-if="g.id !== 'parent'" class="muted">{{ g.rows.length }}</span></h4>
        <ul class="issue-deps">
          <li v-for="d in g.rows" :key="`${d.kind}:${d.id}`">
            <button type="button" class="issue-dep" data-testid="issue-dep" :data-id="d.id" @click="emit('show', { target: of.target, id: d.id })">
              <span class="issue-mark" :data-state="d.status"><Icon :name="stateIcon(d.status)" /><span class="visually-hidden">{{ stateWord(t, te, d.status) }}, </span></span>
              <span class="issue-dep-title">{{ d.title }}</span><code>{{ d.id }}</code>
            </button>
          </li>
        </ul>
      </section>

      <section class="issue-section" data-testid="issue-comments" :data-count="issue.comments.length">
        <h4 class="kb-section-title">{{ t('issues.comment.title') }} <span class="muted">{{ issue.comments.length }}</span></h4>
        <ol v-if="issue.comments.length" class="issue-comments">
          <li v-for="c in issue.comments" :key="c.id" data-testid="issue-comment-item" :data-kind="c.author.kind">
            <p class="issue-comment-head"><Icon :name="c.author.kind === 'agent' ? 'agent' : 'user'" /><span>{{ actorWord(t, te, c.author) }}</span><span class="muted">{{ when(c.created_at) }}</span></p>
            <p class="issue-text-block">{{ c.text }}</p>
          </li>
        </ol>
        <form class="issue-comment-form" novalidate @submit.prevent="addComment()">
          <label for="issue-comment">{{ t('issues.comment.label') }}</label>
          <textarea
            id="issue-comment"
            v-model="comment"
            class="input"
            rows="3"
            name="issue-comment"
            :aria-invalid="commentError ? true : undefined"
            :aria-describedby="commentError ? 'issue-comment-error' : undefined"
            data-testid="issue-comment"
            @input="commentError = null"
            @keydown.ctrl.enter.prevent="addComment()"
          />
          <p v-if="commentError" id="issue-comment-error" class="field-error" role="alert" data-testid="issue-comment-error"><Icon name="alert" /><span>{{ commentError }}</span></p>
          <button type="submit" class="btn" :aria-disabled="busy" data-testid="issue-comment-add">{{ t('issues.comment.add') }}</button>
        </form>
      </section>
    </template>
  </section>
</template>
