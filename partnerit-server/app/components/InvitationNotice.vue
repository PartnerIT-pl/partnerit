<script setup lang="ts">
// The one-time invitation link the server has just issued. The server gives it once, in the answer to the request, and
// the page keeps it only in memory until the administrator hides it or leaves the view: it is never written to the
// address, to storage or to a log. The heading takes the focus, so the result of the action is where the reader is;
// copying the link is the one thing to do here, so it is a button with words, not an icon.
import type { Invitation } from '~/utils/api-types'

defineProps<{ email: string; invitation: Invitation }>()
defineEmits<{ close: [] }>()
const { t } = useI18n()
const { status, copy } = useCopy()
const title = ref<HTMLElement | null>(null)
const id = useId()
onMounted(() => title.value?.focus())
</script>

<template>
  <section class="notice notice-success" :aria-labelledby="id" data-invitation>
    <AppIcon name="check-circle" />
    <h2 :id="id" ref="title" class="notice-title" tabindex="-1">{{ t('users.invitationTitle', { email }) }}</h2>
    <p>{{ t('users.invitationText') }}</p>
    <p><code class="invitation-link" data-invitation-link>{{ invitation.url }}</code></p>
    <p>{{ t('users.invitationExpires', { when: utcTime(invitation.expiresAt, false) }) }}</p>
    <div class="button-row">
      <button type="button" class="button button-primary" data-action="copy-invitation" @click="copy(invitation.url)"><AppIcon name="copy" />{{ t('users.invitationCopy') }}</button>
      <button type="button" class="button" data-action="hide-invitation" @click="$emit('close')">{{ t('users.invitationHide') }}</button>
      <span v-if="status" class="copy-status" aria-hidden="true">{{ status }}</span>
    </div>
  </section>
</template>
