<script setup lang="ts">
// The entry of the signed-in area (`/`, and `/admin`, where the sign-in page sends a browser session): it has no
// content of its own and moves the visitor to the first view of their role. Without a session the visitor is sent to
// the sign-in page, and to the setup page while the second factor is not enrolled (see useSession).
const { t } = useI18n()
const session = useSession()
useHead({ title: () => t('common.loading') })

onMounted(async () => {
  const me = await session.ensure()
  if (me) await navigateTo(homeFor(me.roles), { replace: true })
})
</script>

<template>
  <div class="page">
    <p class="loading">
      <progress class="spinner" :aria-label="t('common.loading')" />
      <span aria-hidden="true">{{ t('common.loading') }}</span>
    </p>
  </div>
</template>
