<script setup lang="ts">
// The frame of every page: the language of the document, the title of the browser tab ("View | product"), the layout
// a page asks for (`default`: the signed-in shell; `bare`: sign-in and first-login setup), and the two live regions
// through which results and failures are said to a screen reader (see useAnnounce).
const { t, locale } = useI18n()
const { polite, assertive } = useAnnounce()
useHead({
  htmlAttrs: { lang: locale },
  titleTemplate: (title) => (title ? `${title} | ${t('app.title')}` : t('app.title')),
})
</script>

<template>
  <!-- Says the title of the new view to a screen reader after a move between views. -->
  <NuxtRouteAnnouncer />
  <NuxtLayout>
    <NuxtPage />
  </NuxtLayout>
  <div class="visually-hidden" role="status" aria-live="polite">{{ polite }}</div>
  <div class="visually-hidden" role="alert" aria-live="assertive">{{ assertive }}</div>
</template>
