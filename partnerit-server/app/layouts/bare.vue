<script setup lang="ts">
// The page of the sign-in and of the first-login setup: one narrow column and nothing that needs a session.
const { t } = useI18n()
</script>

<template>
  <div class="bare">
    <div class="bare-column">
      <p class="bare-name"><BrandLockup /><span class="visually-hidden">{{ t('app.name') + ' ' }}</span><span>{{ t('app.server') }}</span></p>
      <main id="main" class="stack">
        <slot />
      </main>
    </div>
  </div>
</template>
