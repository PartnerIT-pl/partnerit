<script setup lang="ts">
// What was collected from a cluster or an account, on its page (KbView.vue): when, and for the last collection of this core
// what each collector did and every command that ran, because the person let PartnerIT read their cluster. "Collect now"
// contacts it and says so. The switch that turns the collection off is in "Manage" with the other settings.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError } from '../api'
import { kb } from '../kb'
import { kbErrorText, when } from '../kb-text'
import { cloudName, collectTarget, meaningOf, providerOf, targets } from '../targets'
import type { CollectorOutcome, TargetRow } from '../targets-api'
import Icon from './ui/Icon.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ target: TargetRow }>()
const { t, te } = useI18n()
const problem = ref<string | null>(null)
const of = computed(() => (props.target.kind === 'cluster' ? 'cluster' : 'account'))
const collecting = computed(() => targets.contacting?.record === props.target.record_id && targets.contacting.what === 'collect')
const last = computed(() => props.target.last_collection)
const report = computed(() => last.value.report)

async function collect(): Promise<void> {
  if (targets.contacting) return
  problem.value = null
  try {
    await collectTarget(props.target.record_id)
  } catch (e) {
    problem.value = kbErrorText(t, te, asApiError(e))
  }
}

/** What the collection came to, in a sentence; where the login stopped it, what the login said. */
const outcome = computed(() => {
  const r = report.value
  if (!r) return ''
  const text = t(`targets.collect.outcome.${r.outcome}`)
  const state = r.check && meaningOf(r.check.state) !== 'usable' ? ` ${t('targets.check.one', { name: r.check.context ?? r.check.profile ?? '', state: t(`targets.way.state.${meaningOf(r.check.state)}`) })}` : ''
  return text + state + (r.clusters_linked ? ` ${t('targets.collect.clustersLinked', { n: r.clusters_linked })}` : '')
})

const collectorName = (id: string) => (te(`targets.collector.${id.replace('.', '_')}`) ? t(`targets.collector.${id.replace('.', '_')}`) : id)
const statusName = (c: CollectorOutcome) => {
  const key = c.status.toLowerCase().replace(/[^a-z]/g, '')
  return te(`targets.collect.status.${key}`) ? t(`targets.collect.status.${key}`) : c.status
}
const ok = (c: CollectorOutcome) => !/fail|notrun|not_run/i.test(c.status)
/** The numbers that say something: a collector that found nothing new has one word. */
const numbers = (c: CollectorOutcome) =>
  (['added', 'superseded', 'unchanged', 'gone', 'to_confirm', 'secrets'] as const)
    .filter((k) => c[k] > 0)
    .map((k) => t(`targets.collect.number.${k}`, { n: c[k] }))
    .join(', ')
</script>

<template>
  <section class="kb-part" aria-labelledby="target-collection-title" data-testid="target-collection" :data-outcome="report?.outcome">
    <div class="kb-part-head">
      <h4 id="target-collection-title" class="kb-section-title">{{ t('targets.collect.title') }}</h4>
      <button v-if="target.ways.length && !target.collection_disabled" type="button" class="btn btn-sm" aria-describedby="target-collect-hint" :aria-disabled="Boolean(targets.contacting) || undefined" data-testid="target-collect" @click="collect()">
        <Icon name="refresh" />{{ t(collecting ? 'targets.collect.running' : 'targets.collect.now') }}
      </button>
    </div>
    <p v-if="target.collection_disabled" data-testid="target-collection-off">{{ t('targets.collect.offShort') }}</p>
    <p v-else-if="target.ways.length" id="target-collect-hint" class="field-hint">{{ t(`targets.collect.hint.${of}`, { cloud: cloudName(t, providerOf(target)) }) }}</p>
    <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="target-collect-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
    <p data-testid="target-collected">{{ last.at ? t('targets.collect.last', { time: when(last.at) }) : t('targets.collect.never') }}</p>
    <template v-if="report">
      <p role="status" data-testid="target-report-outcome">{{ outcome }}</p>
      <ul v-if="report.collectors.length" class="kb-placement-list" data-testid="target-report">
        <li v-for="c in report.collectors" :key="c.collector" class="kb-placement" data-testid="target-report-collector" :data-collector="c.collector" :data-status="c.status">
          <span class="kb-placement-name"><span>{{ collectorName(c.collector) }}</span><StatusBadge v-if="!ok(c)" tone="warning" icon="alert">{{ statusName(c) }}</StatusBadge></span>
          <span class="muted">{{ numbers(c) || (ok(c) ? statusName(c) : '') }}</span>
        </li>
      </ul>
      <details v-if="report.commands.length" class="kb-more-part" data-testid="target-commands">
        <summary>{{ t('targets.collect.commands', { n: report.commands.length }) }}</summary>
        <ol class="target-commands">
          <li v-for="(c, i) in report.commands" :key="i" data-testid="target-command" :data-outcome="c.outcome">
            <code>{{ c.command }}</code>
            <span class="muted">{{ c.outcome === 'ok' ? t('targets.collect.commandOk', { n: c.seconds }) : t('targets.collect.commandBad', { state: t(`targets.way.state.${meaningOf(c.outcome)}`) }) }}</span>
          </li>
        </ol>
      </details>
    </template>
  </section>
</template>
