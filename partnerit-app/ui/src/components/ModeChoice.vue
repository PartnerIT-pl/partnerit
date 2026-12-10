<script setup lang="ts">
// The first-start screen: how the application works, standalone or with the organisation's server. Nothing has
// started yet (no terminal, no login), and the answer restarts the application in the chosen mode.
//
// Two choice cards (ui-components/card, "choice cards"): each tile is a <label> with a native radio button as its
// direct child, so the tiles are one radio group. The keyboard works as in any group (Tab enters it, the arrow keys
// move and choose, Space chooses, Enter submits the form). The whole tile is the click target. The radio's
// name is the tile's title and its description the tile's facts, so a screen reader does not read the whole tile as
// one name. Choosing a tile only marks it: the form has its own submit button (forms/forms: a radio button never
// submits by itself), which is never disabled; pressed with nothing chosen it says so and puts the keyboard on the
// first tile. Neither mode is chosen in advance, and the screen opens with the keyboard on its heading (as a view that
// has just opened does), one Tab before the tiles: a ring on the first tile would read as a choice already made.
import { computed, nextTick, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { WorkMode } from '../api'
import { changeWorkMode, WORK_MODES } from '../mode'
import { app } from '../state'
import { errorText } from '../text'
import ModeIllustration from './ModeIllustration.vue'
import RestartingState from './RestartingState.vue'
import Icon from './ui/Icon.vue'
import BrandLockup from './ui/BrandLockup.vue'

const { t, te } = useI18n()
const FACTS = ['account', 'server', 'data'] as const

const choice = ref<WorkMode | null>(null)
/** Submitted with nothing chosen. */
const missing = ref(false)
/** The application refused the choice (the settings file could not be written). */
const problem = ref<string | null>(null)
const restarting = ref<WorkMode | null>(null)
const tiles = ref<HTMLElement | null>(null)
const title = ref<HTMLElement | null>(null)

onMounted(() => title.value?.focus())

// PARTNERIT_WORK_MODE held something that is not a mode: it was ignored, which is why this screen is shown.
const envError = computed(() => {
  const code = app.state?.work_mode.error
  return code ? errorText(t, te, { code }) : null
})

async function submit(): Promise<void> {
  problem.value = null
  const mode = choice.value
  if (!mode) {
    missing.value = true
    tiles.value?.querySelector<HTMLInputElement>('input[type=radio]')?.focus()
    return
  }
  restarting.value = mode
  const refused = await changeWorkMode(mode)
  if (!refused) return
  restarting.value = null
  problem.value = errorText(t, te, refused)
  await nextTick()
  tiles.value?.querySelector<HTMLInputElement>('input[type=radio]:checked')?.focus()
}
</script>

<template>
  <main class="center-screen mode-choice" data-testid="mode-choice">
    <div class="mode-column" :data-restarting="restarting ? 'true' : undefined">
      <header class="mode-head">
        <p class="mode-brand"><BrandLockup /><span class="visually-hidden">{{ t('app.title') }}</span></p>
        <h1 v-if="!restarting" id="mode-title" ref="title" tabindex="-1">{{ t('mode.choice.title') }}</h1>
        <p v-if="!restarting" id="mode-intro" class="muted">{{ t('mode.choice.intro') }}</p>
      </header>
      <RestartingState v-if="restarting" :mode="restarting" title-id="mode-restarting-title" />
      <form v-else class="mode-form" novalidate data-testid="mode-form" @submit.prevent="submit">
        <fieldset class="mode-set" :aria-describedby="missing ? 'mode-missing' : 'mode-intro'">
          <legend class="visually-hidden">{{ t('mode.choice.legend') }}</legend>
          <div ref="tiles" class="mode-tiles">
            <label v-for="m in WORK_MODES" :key="m" class="mode-tile" :data-checked="choice === m" :data-testid="`mode-tile-${m}`">
              <ModeIllustration :mode="m" />
              <input
                v-model="choice"
                type="radio"
                name="work-mode"
                :value="m"
                :aria-labelledby="`mode-${m}-title`"
                :aria-describedby="`mode-${m}-facts`"
                :data-testid="`mode-radio-${m}`"
                @change="missing = false"
              />
              <h2 :id="`mode-${m}-title`">{{ t(`mode.choice.${m}.title`) }}</h2>
              <ul :id="`mode-${m}-facts`" class="mode-facts">
                <li v-for="f in FACTS" :key="f">{{ t(`mode.choice.${m}.${f}`) }}</li>
              </ul>
            </label>
          </div>
        </fieldset>
        <p v-if="missing" id="mode-missing" class="field-error" role="alert" data-testid="mode-missing">
          <Icon name="alert" /><span>{{ t('mode.choice.missing') }}</span>
        </p>
        <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="mode-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
        <div class="mode-actions">
          <button type="submit" class="btn btn-primary" data-testid="mode-continue">{{ t('mode.choice.continue') }}</button>
          <p class="field-hint">{{ t('mode.choice.restartHint') }}</p>
        </div>
      </form>
      <p v-if="envError && !restarting" class="quiet-note" data-testid="mode-env-error"><Icon name="info" /><span>{{ envError }}</span></p>
    </div>
  </main>
</template>
