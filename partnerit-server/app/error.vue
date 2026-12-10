<script setup lang="ts">
// What a visitor sees at an address that is no page of this server, or when a page could not be drawn at all: the
// same narrow frame as the sign-in page, the reason in words, and a way on. Nothing of the error itself is shown (a
// stack or a server message is for the log, not for the visitor); the status decides only which of two texts appears.
import type { NuxtError } from '#app'

const props = defineProps<{ error: NuxtError }>()
const { t, locale } = useI18n()
const missing = computed(() => props.error?.statusCode === 404)
const title = computed(() => (missing.value ? t('error.missingTitle') : t('error.otherTitle')))
useHead({ htmlAttrs: { lang: locale }, title: () => `${title.value} | ${t('app.title')}` })
/** Leaves the error state and goes to the start, which forwards to the first view of the visitor's role. */
const home = () => clearError({ redirect: '/' })
</script>

<template>
  <div class="bare">
    <div class="bare-column">
      <p class="bare-name"><BrandLockup /><span class="visually-hidden">{{ t('app.name') + ' ' }}</span><span>{{ t('app.server') }}</span></p>
      <main id="main" class="stack" :data-error-page="missing ? 'missing' : 'other'">
        <h1>{{ title }}</h1>
        <p>{{ missing ? t('error.missingText') : t('error.otherText') }}</p>
        <p><a class="button button-primary" href="/" @click.prevent="home">{{ t('error.home') }}</a></p>
      </main>
    </div>
  </div>
</template>
