<script setup lang="ts">
// The page of the sign-in and of the first-login setup: one narrow column and nothing that needs a session.
const { t } = useI18n()
</script>

<template>
  <div class="bare">
    <div class="bare-column">
      <p class="bare-name">{{ t('app.name') }} · {{ t('app.server') }}</p>
      <main id="main" class="stack">
        <slot />
      </main>
    </div>
  </div>
</template>
