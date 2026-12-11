<script setup lang="ts">
// The signed-in person's language of the server's pages, in the account panel (there is no per-user settings page;
// the panel is where a person sees and manages their own account). Three choices: follow the browser, Polish,
// English, side by side (the panel stays short at large text). Each language is named in itself, so a person who
// cannot read the current language still finds their own.
// The choice is applied with an explicit Save, not on a change of the radio (arrow keys move the choice, and every
// move would otherwise switch the whole page). Saving switches the open page without a reload (useLanguage).
const { t } = useI18n()
const session = useSession()
const { choice, saving, set } = useLanguage()
const { announce } = useAnnounce()
const id = useId()

const OPTIONS: { value: LanguageChoice; name?: string; lang?: AppLocale }[] = [
  { value: 'auto' },
  { value: 'pl', name: 'Polski', lang: 'pl' },
  { value: 'en', name: 'English', lang: 'en' },
]

const selected = ref<LanguageChoice>('auto')
const error = ref('')

// The stored choice comes with GET /api/me; after a save useLanguage keeps it.
watch(
  () => choice.value ?? session.me.value?.language ?? null,
  (value) => {
    if (value) selected.value = value
  },
  { immediate: true },
)

// What "Automatic" gives now: the server reads it from this browser's Accept-Language, by the same rule it applies.
const browserLocale = computed(() => session.me.value?.browserLocale ?? null)

async function save() {
  error.value = ''
  try {
    await set(selected.value)
    if (session.me.value) session.me.value.language = selected.value
    announce(t('language.saved'))
  } catch (failure) {
    const status = statusOf(failure)
    if (status === 401) {
      session.expired()
      return
    }
    error.value = status ? t('language.failed') : t('language.offline')
  }
}
</script>

<template>
  <form class="language-form" data-form="language" @submit.prevent="save">
    <fieldset class="fieldset" :aria-describedby="error ? `${id}-error` : undefined">
      <legend>{{ t('language.legend') }}</legend>
      <div class="language-options">
        <label v-for="option in OPTIONS" :key="option.value" class="check">
          <input
            v-model="selected"
            type="radio"
            name="language"
            :value="option.value"
            :data-language="option.value"
            :aria-describedby="option.value === 'auto' && browserLocale ? `${id}-auto` : undefined"
          />
          <span v-if="option.name" :lang="option.lang">{{ option.name }}</span>
          <span v-else>{{ t('language.auto') }}</span>
        </label>
      </div>
      <p v-if="browserLocale" :id="`${id}-auto`" class="field-hint">
        {{ t('language.autoHint', { language: t(`language.name.${browserLocale}`) }) }}
      </p>
      <p v-if="error" :id="`${id}-error`" class="field-error"><AppIcon name="alert" />{{ error }}</p>
    </fieldset>
    <button type="submit" class="button" data-action="language-save" :disabled="saving">{{ t('common.save') }}</button>
  </form>
</template>
