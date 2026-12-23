<script setup lang="ts">
// How a Kubernetes cluster or a cloud account is reached, at the top of its page (KbView.vue): the contexts or profiles of
// this core, each with the state of its login at the last check and what the person does about it; then the ones whose file
// no longer has them, and the ways of other cores.
//
// PartnerIT never signs in: where a login is needed, the command is there to copy (CopyCommand.vue) and the person runs it.
// Looking at the page contacts nothing; "Check now" does, and the line above the list says so. A context whose cluster is
// not certain must not be used: it says so in words, and leads to the question (TargetLink.vue) that settles it.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError } from '../api'
import { coreTag } from '../cores'
import { kb } from '../kb'
import { openKbDialog } from '../kb-dialogs'
import { kbErrorText, when } from '../kb-text'
import { app } from '../state'
import { checkTarget, cloudName, loginCommand, meaningOf, providerOf, targets, textOf, unlinkWay, WAY_ICON, WAY_TONE, wayHint } from '../targets'
import type { TargetRow, Way } from '../targets-api'
import CopyCommand from './ui/CopyCommand.vue'
import Icon from './ui/Icon.vue'
import RowMenu, { type RowAction } from './ui/RowMenu.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ target: TargetRow }>()
const { t, te } = useI18n()
/** What the texts call the record: a cluster, an account, a subscription or a project. */
const of = computed(() => textOf(props.target))
/** A cloud account's provider (AWS, Azure, Google Cloud): whom a check contacts and what its login is called. */
const provider = computed(() => (props.target.kind === 'cluster' ? null : providerOf(props.target)))
const cloud = computed(() => ({ cloud: cloudName(t, provider.value) }))
/** What a way is: a context of kubectl, a profile of AWS, a subscription of Azure, a project of Google Cloud. */
const wayWord = (w: { context: string | null }) => t(w.context ? 'targets.way.context' : provider.value === 'azure' ? 'targets.way.subscription' : provider.value === 'gcp' ? 'targets.way.project' : 'targets.way.profile')
const checking = computed(() => targets.contacting?.record === props.target.record_id && targets.contacting.what === 'check')
const nameOf = (w: { context: string | null; profile: string | null; binding?: string }) => w.context ?? w.profile ?? w.binding ?? ''
/** The core's name, when this window has more than one: a login is done on the computer of that core. */
const coreName = computed(() => coreTag(t, app.state?.active_core))

async function check(binding: string | null = null): Promise<void> {
  if (targets.contacting) return
  kb.status = null
  try {
    const answer = await checkTarget(props.target.record_id, binding)
    const ways = [...answer.contexts, ...answer.profiles]
    if (answer.outcome !== 'checked') kb.status = { tone: 'info', text: t(`targets.check.${answer.outcome}`, { name: props.target.label }) }
    else {
      const bad = ways.filter((w) => meaningOf(w.state) !== 'usable')
      const parts = bad.map((w) => t('targets.check.one', { name: w.context ?? w.profile ?? '', state: t(`targets.way.state.${meaningOf(w.state)}`) }) + (meaningOf(w.state) === 'failed' && w.message ? ` ${w.message}` : ''))
      kb.status = bad.length ? { tone: 'danger', text: parts.join(' ') } : { tone: 'info', text: t(`targets.check.ok.${of.value}`, { name: props.target.label }) }
    }
  } catch (e) {
    kb.status = { tone: 'danger', text: kbErrorText(t, te, asApiError(e)) }
  }
}

async function unlink(w: { binding: string; context: string | null; profile: string | null }): Promise<void> {
  try {
    await unlinkWay(props.target, w)
    kb.status = { tone: 'info', text: t('targets.way.unlinked', { way: nameOf(w), name: props.target.label }) }
  } catch (e) {
    kb.status = { tone: 'danger', text: kbErrorText(t, te, asApiError(e)) }
  }
}

const actionsOf = (w: Way): RowAction[] => [
  ...(props.target.ways.length > 1 && !props.target.collection_disabled ? [{ label: t('targets.way.check'), icon: 'refresh' as const, testid: 'target-way-check', run: () => void check(w.binding) }] : []),
  { label: t('targets.way.unlink'), icon: 'x', testid: 'target-way-unlink', run: () => void unlink(w) },
]
const gone = (w: { binding: string; context: string | null; profile: string | null }): RowAction[] => [{ label: t('targets.way.unlink'), icon: 'x', testid: 'target-way-unlink', run: () => void unlink(w) }]
</script>

<template>
  <section class="kb-part" aria-labelledby="target-ways-title" data-testid="target-ways" :data-count="target.ways.length">
    <div class="kb-part-head">
      <h4 id="target-ways-title" class="kb-section-title">{{ t('targets.ways.title') }} <span class="muted">{{ target.ways.length }}</span></h4>
      <button v-if="target.ways.length && !target.collection_disabled" type="button" class="btn btn-sm" aria-describedby="target-ways-hint" :aria-disabled="Boolean(targets.contacting) || undefined" data-testid="target-check" @click="check()">
        <Icon name="refresh" />{{ t(checking ? 'targets.ways.checking' : 'targets.ways.check') }}
      </button>
    </div>
    <p v-if="target.ways.length" id="target-ways-hint" class="field-hint" data-testid="target-ways-hint">{{ t(target.collection_disabled ? `targets.collect.off.${of}` : `targets.ways.hint.${target.kind === 'cluster' ? 'cluster' : 'account'}`, cloud) }}</p>
    <p v-else-if="target.other_cores.length" class="field-hint" data-testid="target-ways-elsewhere">{{ t(`targets.ways.elsewhere.${of}`, cloud) }}</p>
    <p v-else class="field-hint" data-testid="target-ways-none">{{ t(`targets.ways.none.${of}`, cloud) }}</p>

    <ul v-if="target.ways.length || target.gone_ways.length" class="kb-placement-list">
      <li v-for="w in target.ways" :key="w.binding" class="access-entry" data-testid="target-way" :data-binding="w.binding" :data-state="w.state ?? ''" :data-meaning="w.meaning">
        <div class="access-main">
          <p class="access-line">
            <span class="access-protocol">{{ wayWord(w) }}</span>
            <code class="access-target">{{ nameOf(w) }}</code>
            <StatusBadge :tone="WAY_TONE[w.meaning]" :icon="WAY_ICON[w.meaning]" data-testid="target-way-state">{{ t(`targets.way.state.${w.meaning}`) }}</StatusBadge>
          </p>
          <p class="access-meta">
            <span v-if="w.server"><code>{{ w.server }}</code></span>
            <span v-if="w.region">{{ t('targets.way.region', { region: w.region }) }}</span>
            <span v-if="w.login && te(`targets.login.${w.login}`)">{{ t(`targets.login.${w.login}`) }}</span>
            <span v-if="w.identity">{{ t('targets.way.identity', { name: w.identity }) }}</span>
            <span><code>{{ w.config }}</code></span>
            <span data-testid="target-way-checked">{{ w.verified_at ? t('targets.way.checked', { time: when(w.verified_at) }) : t('targets.way.notChecked') }}</span>
          </p>
          <template v-if="wayHint(t, w, provider)">
            <p class="target-way-hint" data-testid="target-way-hint">{{ wayHint(t, w, provider) }}</p>
            <template v-if="w.meaning === 'needs_login' || w.meaning === 'needs_person'">
              <CopyCommand :command="loginCommand(w, provider)" testid="target-login-command" />
              <p class="access-meta">{{ coreName ? t('targets.way.runThere', { core: coreName }) : t('targets.way.run') }}</p>
            </template>
          </template>
        </div>
        <div class="actions access-actions">
          <button v-if="w.context && w.meaning === 'do_not_use'" type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="target-way-decide" @click="openKbDialog({ kind: 'target-link', system: null, context: { context: w.context, config: w.config } })">{{ t('targets.way.decide') }}</button>
          <RowMenu :of="nameOf(w)" :actions="actionsOf(w)" testid="target-way-menu" />
        </div>
      </li>
      <li v-for="w in target.gone_ways" :key="w.binding" class="access-entry" data-testid="target-way-gone" :data-binding="w.binding">
        <div class="access-main">
          <p class="access-line">
            <span class="access-protocol">{{ wayWord(w) }}</span>
            <code class="access-target">{{ nameOf(w) }}</code>
            <StatusBadge icon="clock">{{ t('targets.way.gone') }}</StatusBadge>
          </p>
          <p class="access-meta">{{ t('targets.way.goneHint', { file: w.config }) }}</p>
        </div>
        <div class="actions access-actions"><RowMenu :of="nameOf(w)" :actions="gone(w)" testid="target-way-menu" /></div>
      </li>
    </ul>

    <template v-if="target.other_cores.length">
      <h5 class="target-subtitle">{{ t('targets.other.title') }}</h5>
      <ul class="kb-placement-list" data-testid="target-other-cores">
        <li v-for="(w, i) in target.other_cores" :key="i" class="access-entry" data-testid="target-other-core" :data-meaning="w.meaning">
          <div class="access-main">
            <p class="access-line">
              <code>{{ w.core }}</code>
              <StatusBadge :tone="WAY_TONE[w.meaning]" :icon="WAY_ICON[w.meaning]">{{ t(`targets.way.state.${w.meaning}`) }}</StatusBadge>
            </p>
            <p class="access-meta">
              <span>{{ wayWord(w) }} <code>{{ nameOf(w) }}</code></span>
              <span v-if="w.verified_at">{{ t('targets.way.checked', { time: when(w.verified_at) }) }}</span>
            </p>
          </div>
        </li>
      </ul>
    </template>
  </section>
</template>
