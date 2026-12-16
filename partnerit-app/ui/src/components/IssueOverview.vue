<script setup lang="ts">
// The first look at the issues: how many there are of each state, what can be started, what is in progress and by whom,
// what waits and for what, and the systems by their open issues. The numbers are the ways into the lists: each opens the
// list it counts. No charts: five numbers say the same in less room.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { blockedOnes, databases, issueKey, issues, numbers, readyOnes, sameIssue, startedOnes, targetKey, type IssueFilter, type IssueRefOf, type IssuesView } from '../issues'
import { placeWord } from '../issue-text'
import type { IssueRow } from '../issues-api'
import IssueLine from './IssueLine.vue'

const emit = defineEmits<{ show: [issue: IssueRefOf]; follow: [view: IssuesView, filter: Partial<IssueFilter>] }>()
const { t } = useI18n()
const FIRST = 6

const stats = computed<{ id: string; n: number; view: IssuesView; state: string }[]>(() => {
  const n = numbers.value
  return [
    { id: 'ready', n: n.ready, view: 'ready', state: '' },
    { id: 'in_progress', n: n.in_progress, view: 'open', state: 'in_progress' },
    { id: 'blocked', n: n.blocked, view: 'open', state: 'blocked' },
    { id: 'open', n: n.open, view: 'open', state: '' },
    ...(n.closed === null ? [] : [{ id: 'closed', n: n.closed, view: 'all' as const, state: 'closed' }]),
  ]
})
const parts = computed<{ id: string; rows: IssueRow[]; view: IssuesView; state: string }[]>(() => [
  { id: 'ready', rows: readyOnes.value, view: 'ready', state: '' },
  { id: 'in_progress', rows: startedOnes.value, view: 'open', state: 'in_progress' },
  { id: 'blocked', rows: blockedOnes.value, view: 'open', state: 'blocked' },
])
/** The databases that have open issues, the fullest first; one alone says nothing the numbers do not. */
const places = computed(() => databases.value.filter((d) => d.counts.open > 0).sort((a, b) => b.counts.open - a.counts.open))
</script>

<template>
  <div class="issues-overview" data-testid="issues-overview">
    <ul class="issue-stats" :aria-label="t('issues.overview.numbers')">
      <li v-for="s in stats" :key="s.id">
        <button type="button" class="issue-stat" data-issue-item :data-testid="`issues-stat-${s.id}`" :data-count="s.n" @click="emit('follow', s.view, { state: s.state })">
          <span class="issue-stat-n">{{ s.n }}</span><span class="issue-stat-label">{{ t(`issues.overview.stat.${s.id}`) }}</span>
        </button>
      </li>
    </ul>
    <div class="issue-parts">
      <section v-for="p in parts" :key="p.id" class="issue-part" :aria-labelledby="`issues-part-${p.id}`" :data-testid="`issues-part-${p.id}`" :data-count="p.rows.length">
        <h3 :id="`issues-part-${p.id}`" class="kb-section-title">{{ t(`issues.overview.part.${p.id}`) }} <span class="muted">{{ p.rows.length }}</span></h3>
        <p v-if="!p.rows.length" class="field-hint">{{ t(`issues.overview.none.${p.id}`) }}</p>
        <ul v-else class="issue-rows">
          <li v-for="r in p.rows.slice(0, FIRST)" :key="issueKey(r)">
            <button type="button" class="issue-row" data-issue-item data-testid="issue-row" :data-id="r.id" :data-issue-key="issueKey(r)" :data-current="sameIssue(issues.selected, r) || undefined" :aria-current="sameIssue(issues.selected, r) ? 'true' : undefined" @click="emit('show', r)"><IssueLine :issue="r" /></button>
          </li>
        </ul>
        <button v-if="p.rows.length > FIRST" type="button" class="btn btn-sm btn-quiet kb-more" data-issue-item @click="emit('follow', p.view, { state: p.state })">{{ t('issues.overview.more', { n: p.rows.length }) }}</button>
      </section>
      <section v-if="places.length > 1" class="issue-part" aria-labelledby="issues-part-places" data-testid="issues-part-places">
        <h3 id="issues-part-places" class="kb-section-title">{{ t('issues.overview.places') }}</h3>
        <table class="issue-places">
          <thead>
            <tr>
              <th scope="col">{{ t('issues.filter.target') }}</th>
              <th scope="col" class="num">{{ t('issues.overview.stat.ready') }}</th>
              <th scope="col" class="num">{{ t('issues.overview.stat.blocked') }}</th>
              <th scope="col" class="num">{{ t('issues.overview.stat.open') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="d in places" :key="targetKey(d.db.target)" data-testid="issues-place" :data-target="targetKey(d.db.target)">
              <th scope="row"><button type="button" class="btn-link" data-issue-item @click="emit('follow', 'open', { target: targetKey(d.db.target), state: '' })">{{ placeWord(t, d.db) }}</button></th>
              <td class="num">{{ d.counts.ready }}</td>
              <td class="num">{{ d.counts.blocked }}</td>
              <td class="num">{{ d.counts.open }}</td>
            </tr>
          </tbody>
        </table>
      </section>
    </div>
  </div>
</template>
