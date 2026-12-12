<script setup lang="ts">
// What ssh says, for information only, while the window links a core over SSH (`ssh-link-notice`, ssh-link.ts): most
// often a security key waiting for a touch. It is shown where the link is being made, under what that place says about
// it: the starting screen, the busy line of the registration, the band of a link being linked again. It blocks nothing
// and takes no keyboard. The region is a polite live region that exists before the notice, so its arrival is announced
// (accessibility/live-regions). ssh's own words are quoted, untranslated; a security key's touch is also said in the
// interface's language, because that is what the person has to do. Inside a band that is already a message (the link
// being linked again, CoreLinkBand.vue) it is a plain line of that band (`plain`), not a box in a box.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { sshLink } from '../ssh-link'
import Icon from './ui/Icon.vue'

defineProps<{ plain?: boolean }>()
const { t } = useI18n()
const touch = computed(() => /user presence|touch/i.test(sshLink.notice?.text ?? ''))
</script>

<template>
  <div class="ssh-link-notice" role="status" data-testid="ssh-link-notice-region">
    <p v-if="sshLink.notice && plain" class="ssh-link-notice-line" data-testid="ssh-link-notice" :data-kind="sshLink.notice.kind">
      <strong>{{ touch ? t('sshLink.notice.touch') : t('sshLink.notice.says') }}</strong>
      {{ ' ' }}<span class="ssh-link-notice-text">{{ sshLink.notice.text }}</span>
    </p>
    <p v-else-if="sshLink.notice" class="message" data-tone="info" data-testid="ssh-link-notice" :data-kind="sshLink.notice.kind">
      <Icon :name="touch ? 'key' : 'info'" />
      <span class="stack">
        <strong>{{ touch ? t('sshLink.notice.touch') : t('sshLink.notice.says') }}</strong>
        <span class="ssh-link-notice-text">{{ sshLink.notice.text }}</span>
      </span>
    </p>
  </div>
</template>
