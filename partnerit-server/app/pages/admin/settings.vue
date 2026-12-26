<script setup lang="ts">
// The one setting of the server a manager decides: how long the offline ticket of a desktop application lives
// (GET and PUT /api/manager/settings/ticket-lifetime; administrator and manager). The server keeps seconds and gives
// the allowed range; the page lets the value be typed in the unit people think in and sends whole seconds.
import type { TicketLifetime } from '~/utils/api-types'

const { t, locale } = useI18n()
const PATH = '/api/manager/settings/ticket-lifetime'
const { data, state, reload } = useApi<TicketLifetime>(() => ({ path: PATH }))
const { busy, failure, send, clear } = useAction()

const amount = ref('')
const unit = ref<TimeUnit>('hours')
const error = ref('')
const saved = ref('')
const field = ref<HTMLInputElement | null>(null)
const units = computed(() => (Object.keys(TIME_UNITS) as TimeUnit[]).map((value) => ({ value, label: t(`settings.unit.${value}`) })))

/** "24 hours" in the words of the language; where the browser cannot, the number with the unit's name. */
function words(seconds: number): string {
  const { amount: count, unit: name } = wholeUnit(seconds)
  return durationWords(seconds, locale.value) ?? `${count} ${t(`settings.unit.${name}`)}`
}

function show(seconds: number | undefined) {
  if (seconds === undefined) return
  const whole = wholeUnit(seconds)
  amount.value = String(whole.amount)
  unit.value = whole.unit
}
watch(() => data.value?.seconds, show, { immediate: true })

/** The value the server holds now, after a change whose outcome is not known: also in the field, in place of the one that was typed. */
async function checkAgain() {
  clear()
  await reload()
  show(data.value?.seconds)
}

async function save() {
  saved.value = ''
  const range = data.value
  if (!range) return
  const typed = amount.value.trim()
  const seconds = /^\d{1,9}$/.test(typed) ? Number(typed) * TIME_UNITS[unit.value] : Number.NaN
  error.value = Number.isNaN(seconds) || seconds === 0 ? t('settings.notNumber') : seconds < range.min || seconds > range.max ? t('settings.outOfRange', { min: words(range.min), max: words(range.max) }) : ''
  if (error.value) return field.value?.focus()
  const text = t('settings.savedText', { value: words(seconds) })
  if (!(await send('PUT', PATH, { seconds }, text))) return
  saved.value = text
  await reload()
}
</script>

<template>
  <div class="page page-narrow">
    <PageHead :title="t('settings.title')" />

    <ViewState v-if="state !== 'ready'" :state="state" @retry="reload" />
    <section v-else-if="data" class="panel stack" aria-labelledby="ticket-title">
      <h2 id="ticket-title">{{ t('settings.ticketTitle') }}</h2>
      <p>{{ t('settings.ticketText') }}</p>
      <p data-current>{{ t('settings.current', { value: words(data.seconds) }) }}</p>
      <ActionFailure :failure="failure" @check="checkAgain" />
      <p v-if="saved" class="notice notice-success" data-done><AppIcon name="check-circle" /><span>{{ saved }}</span></p>
      <form class="form" method="post" novalidate data-form="ticket-lifetime" @submit.prevent="save">
        <div class="duration">
          <div class="field">
            <label for="ticket-amount">{{ t('settings.value') }}</label>
            <input id="ticket-amount" ref="field" v-model="amount" class="input" name="amount" type="text" inputmode="numeric" autocomplete="off" required :aria-invalid="error ? 'true' : undefined" :aria-describedby="error ? 'ticket-error ticket-hint' : 'ticket-hint'" />
          </div>
          <div class="field">
            <label for="ticket-unit">{{ t('settings.unitLabel') }}</label>
            <select id="ticket-unit" v-model="unit" class="input" name="unit">
              <option v-for="option in units" :key="option.value" :value="option.value">{{ option.label }}</option>
            </select>
          </div>
        </div>
        <span v-if="error" id="ticket-error" class="field-error"><AppIcon name="alert" />{{ error }}</span>
        <span id="ticket-hint" class="field-hint">{{ t('settings.range', { min: words(data.min), max: words(data.max) }) }} {{ t('settings.hint') }}</span>
        <div class="button-row">
          <button class="button button-primary" type="submit" :aria-disabled="busy">{{ t('common.save') }}</button>
        </div>
      </form>
    </section>
  </div>
</template>
