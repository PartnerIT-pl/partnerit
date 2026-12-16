<script setup lang="ts">
// The settings of the collection for the shown system or host (kb_settings_get / _set). The switches of a system apply
// to all its hosts. A host keeps its own switches when it is in systems (owner's decision, 2026-12-10): a collection
// uses the host's own switches and those of every system it is in together, so whatever any of them switches off does
// not run. For a host in systems the tab therefore shows two things:
//   - "In effect" (read-only): what a collection on this host leaves out and who switched it off, the host itself or a
//     named system, with a way to that system (where its switches are changed);
//   - the host's own switches, editable as for any host; a collector a system switches off says so next to its box.
//
// A form (forms/forms): the controls hold a draft, kept per system or host until it is saved or discarded; nothing is
// stored by merely ticking a box. One checkbox turns the whole collection off; each collector has its own checkbox
// (ui-components/checkbox: a native box with its label), grouped by platform in a fieldset with a legend, with what it
// reads and whether it needs root. A change takes effect at the next collection.
//
// Only the collectors that can run on the item are in view (job-7qhx.23): a host's platform is known from its collected
// facts, a system needs the platforms of its hosts together. The others are under "Other systems", which says when one
// of them is switched off. While no platform is known, those of every platform are shown. A cluster or a cloud account
// has no collectors to choose from: the core reads it as a whole, so only the switch of the whole collection is here.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { CollectorInfo } from '../kb-api'
import { discardDraft, draftOf, hostRow, isHost, kb, saveSettings, setDraft, switchesShown } from '../kb'
import { collectorName, collectorPurpose, kbErrorText, platformName } from '../kb-text'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import StatusBadge from './ui/StatusBadge.vue'

const emit = defineEmits<{ 'show-system': [id: string] }>()
const { t, te } = useI18n()

const PLATFORMS = ['linux', 'freebsd', 'windows']
const s = computed(() => kb.settings)
const shown = computed(() => switchesShown())
const dirty = computed(() => Boolean(kb.selected && draftOf(kb.selected)))
/** A host in at least one system: its own switches are not all that applies. */
const inSystems = computed(() => Boolean(s.value && s.value.kind === 'host' && s.value.by_system.length))

const groups = computed(() => {
  const by = new Map<string, CollectorInfo[]>()
  for (const c of s.value?.collectors ?? []) by.set(c.platform, [...(by.get(c.platform) ?? []), c])
  const rank = (p: string) => (PLATFORMS.includes(p) ? PLATFORMS.indexOf(p) : PLATFORMS.length)
  return [...by.entries()].sort((a, b) => rank(a[0]) - rank(b[0])).map(([platform, collectors]) => ({ platform, collectors }))
})

/** The shown item is a cluster or a cloud account. */
const target = computed(() => {
  const row = kb.selected?.kind === 'host' ? hostRow(kb.selected.id) : undefined
  return Boolean(row && !isHost(row))
})
/** The platforms seen in what was collected from the shown host, or from the hosts of the shown system. */
const platforms = computed(() => new Set((kb.facts?.hosts ?? []).flatMap((h) => h.collected.map((f) => f.collector.split('.')[0]!)).filter((p) => PLATFORMS.includes(p))))
const fits = (platform: string) => !platforms.value.size || platforms.value.has(platform)
const shownGroups = computed(() => (target.value ? [] : groups.value.filter((g) => fits(g.platform))))
const otherGroups = computed(() => (target.value ? [] : groups.value.filter((g) => !fits(g.platform))))
const otherOff = computed(() => otherGroups.value.reduce((n, g) => n + g.collectors.length - onCount(g.collectors), 0))

/** Switched off, but not a collector of this build (kept by the application, ignored by the collection). */
const unknownOff = computed(() => (shown.value?.disabled ?? []).filter((id) => !(s.value?.collectors ?? []).some((c) => c.id === id)))

const isOn = (id: string) => !(shown.value?.disabled ?? []).includes(id)
const onCount = (cs: CollectorInfo[]) => cs.filter((c) => isOn(c.id)).length

// ---- what is in effect, and who set it (the stored switches, not the draft)

/** Who switched something off: the host itself (`id` null) or one of its systems. */
interface Source {
  id: string | null
  name: string
}
const hostSource = computed<Source>(() => ({ id: null, name: t('kb.effective.thisHost') }))
const offBySystems = (id: string): Source[] => (s.value?.by_system ?? []).filter((x) => x.disabled.includes(id)).map((x) => ({ id: x.id, name: x.name }))
const sourcesOf = (id: string): Source[] => [...(s.value?.switches.disabled.includes(id) ? [hostSource.value] : []), ...offBySystems(id)]
const collectionOffBy = computed<Source[]>(() => [
  ...(s.value?.switches.collection_disabled ? [hostSource.value] : []),
  ...(s.value?.by_system ?? []).filter((x) => x.collection_disabled).map((x) => ({ id: x.id, name: x.name })),
])
const offItems = computed(() =>
  (s.value?.effective.disabled ?? []).map((id) => {
    const c = s.value?.collectors.find((x) => x.id === id)
    return { id, name: c ? collectorName(t, te, c) : id, sources: sourcesOf(id) }
  }),
)

function setCollection(on: boolean): void {
  const d = shown.value
  if (d) setDraft({ disabled: d.disabled, collectionDisabled: !on })
}

function toggle(id: string, on: boolean): void {
  const d = shown.value
  if (!d) return
  const disabled = on ? d.disabled.filter((x) => x !== id) : [...d.disabled.filter((x) => x !== id), id]
  setDraft({ disabled, collectionDisabled: d.collectionDisabled })
}

const privilegeText = (c: CollectorInfo) => t(c.platform === 'windows' ? 'kb.collection.needsAdmin' : 'kb.collection.needsRoot')
const purposeId = (c: CollectorInfo) => `kb-purpose-${c.id.replace(/[^a-z0-9]+/gi, '-')}`

async function save(): Promise<void> {
  if (!dirty.value || kb.saving) return
  await saveSettings()
}
</script>

<template>
  <LoadingState v-if="kb.detailLoading && !s" :label="t('common.loading')" />
  <p v-else-if="kb.settingsProblem" class="message" data-tone="danger" data-testid="kb-settings-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, kb.settingsProblem) }}</span></p>
  <form
    v-else-if="s && shown"
    class="kb-settings"
    novalidate
    data-testid="kb-settings"
    :data-editable="s.editable"
    :data-applies="s.applies_to.map((a) => `${a.kind}:${a.id}`).join(' ')"
    :data-dirty="dirty"
    @submit.prevent="save"
  >
    <!-- What a collection on this host uses: its own switches and its systems', together. Read-only. -->
    <section
      v-if="inSystems"
      class="kb-effective"
      aria-labelledby="kb-effective-title"
      data-testid="kb-effective"
      :data-disabled="s.effective.disabled.join(' ')"
      :data-collection-disabled="s.effective.collection_disabled"
    >
      <h4 id="kb-effective-title" class="kb-section-title">{{ t('kb.effective.title') }}</h4>
      <p class="field-hint">{{ t('kb.effective.hint') }}</p>
      <p v-if="s.effective.collection_disabled" class="message" data-tone="warning" data-testid="kb-effective-off">
        <Icon name="pause" />
        <span>
          {{ t('kb.effective.collectionOff') }}{{ ' ' }}
          <template v-for="(src, i) in collectionOffBy" :key="src.id ?? 'host'">
            <template v-if="i">, </template>
            <button v-if="src.id" type="button" class="btn-link" data-testid="kb-effective-system" @click="emit('show-system', src.id)">{{ src.name }}</button>
            <span v-else>{{ src.name }}</span>
          </template>
        </span>
      </p>
      <p v-else-if="!offItems.length" class="quiet-note" data-testid="kb-effective-all"><Icon name="check" /><span>{{ t('kb.effective.allRun') }}</span></p>
      <template v-if="offItems.length">
        <p class="kb-effective-lead">{{ t('kb.effective.skipped', { n: offItems.length }) }}</p>
        <ul class="kb-effective-list">
          <li v-for="item in offItems" :key="item.id" data-testid="kb-effective-item" :data-id="item.id" :data-by="item.sources.map((x) => x.id ?? 'host').join(' ')">
            <span class="kb-effective-name">{{ item.name }}</span>
            <span class="kb-effective-by">
              <span class="muted">{{ t('kb.effective.offBy') }}</span>{{ ' ' }}
              <template v-for="(src, i) in item.sources" :key="src.id ?? 'host'">
                <template v-if="i">, </template>
                <button v-if="src.id" type="button" class="btn-link" data-testid="kb-effective-system" @click="emit('show-system', src.id)">{{ src.name }}</button>
                <span v-else>{{ src.name }}</span>
              </template>
            </span>
          </li>
        </ul>
      </template>
    </section>

    <h4 v-if="inSystems" class="kb-section-title" data-testid="kb-own-title">{{ t('kb.collection.ownTitle', { host: s.name }) }}</h4>
    <fieldset class="kb-settings-set" :disabled="!s.editable">
      <legend class="visually-hidden">{{ t('kb.collection.legend') }}</legend>
      <label class="choice kb-master">
        <input
          type="checkbox"
          name="collection"
          :checked="!shown.collectionDisabled"
          data-testid="kb-collection-on"
          aria-describedby="kb-collection-hint"
          @change="setCollection(($event.target as HTMLInputElement).checked)"
        />
        <span>{{ t(s.kind === 'system' ? 'kb.collection.onSystem' : 'kb.collection.onHost', { name: s.name }) }}</span>
      </label>
      <p id="kb-collection-hint" class="field-hint">{{ t('kb.collection.hint') }}</p>
      <p v-if="shown.collectionDisabled" class="message" data-tone="warning" data-testid="kb-collection-off"><Icon name="pause" /><span>{{ t('kb.collection.off') }}</span></p>
    </fieldset>

    <template v-for="part in [{ other: false, list: shownGroups }, { other: true, list: otherGroups }]" :key="String(part.other)">
      <component :is="part.other ? 'details' : 'div'" v-if="part.list.length" class="kb-collector-groups" :class="{ 'kb-more-part': part.other }" :data-testid="part.other ? 'kb-collection-other' : undefined">
        <summary v-if="part.other">{{ t('kb.collection.other') }}<span v-if="otherOff" class="muted">{{ ' ' }}{{ t('kb.collection.otherOff', { n: otherOff }) }}</span></summary>
        <fieldset v-for="g in part.list" :key="g.platform" class="kb-collectors" :disabled="!s.editable" :data-platform="g.platform">
          <legend>
            {{ platformName(t, te, g.platform) }}
            <span class="muted">{{ t('kb.collection.onCount', { on: onCount(g.collectors), total: g.collectors.length }) }}</span>
          </legend>
          <div v-for="c in g.collectors" :key="c.id" class="kb-collector" :data-on="isOn(c.id)">
            <label class="choice">
              <input
                type="checkbox"
                :name="`collector-${c.id}`"
                :checked="isOn(c.id)"
                :aria-describedby="purposeId(c)"
                data-testid="kb-collector"
                :data-id="c.id"
                @change="toggle(c.id, ($event.target as HTMLInputElement).checked)"
              />
              <span>{{ collectorName(t, te, c) }}</span>
            </label>
            <span class="kb-collector-badges">
              <StatusBadge v-if="c.privileged" tone="warning" icon="lock" data-testid="kb-collector-privileged">{{ privilegeText(c) }}</StatusBadge>
              <StatusBadge v-if="inSystems && offBySystems(c.id).length" icon="layers" data-testid="kb-collector-off-by" :data-by="offBySystems(c.id).map((x) => x.id).join(' ')">
                {{ t('kb.collection.offIn', { systems: offBySystems(c.id).map((x) => x.name).join(', ') }) }}
              </StatusBadge>
            </span>
            <p :id="purposeId(c)" class="field-hint kb-collector-purpose">{{ collectorPurpose(t, te, c) }} <code>{{ c.id }}</code></p>
          </div>
        </fieldset>
      </component>
    </template>
    <p v-if="unknownOff.length" class="field-hint" data-testid="kb-collection-unknown">
      {{ t('kb.collection.unknownOff') }} <code v-for="id in unknownOff" :key="id">{{ id }} </code>
    </p>

    <div v-if="s.editable" class="kb-settings-actions" :data-dirty="dirty || undefined">
      <!-- In the bar that stays in view, so a refused save is seen next to the button that sent it. -->
      <p v-if="kb.saveProblem" class="message" data-tone="danger" role="alert" data-testid="kb-settings-error"><Icon name="alert" /><span>{{ kbErrorText(t, te, kb.saveProblem) }}</span></p>
      <button type="submit" class="btn btn-primary" :aria-disabled="!dirty || kb.saving" data-testid="kb-settings-save">
        <progress v-if="kb.saving" class="spinner" :aria-label="t('common.loading')"></progress>{{ t('kb.collection.save') }}
      </button>
      <button v-if="dirty" type="button" class="btn" data-testid="kb-settings-discard" @click="discardDraft()">{{ t('kb.collection.discard') }}</button>
      <p class="muted kb-settings-state" role="status" data-testid="kb-settings-state" :data-state="dirty ? 'changed' : kb.saved ? 'saved' : 'stored'">
        {{ dirty ? t('kb.collection.changed') : kb.saved ? t('kb.collection.saved') : '' }}
      </p>
    </div>
  </form>
</template>
