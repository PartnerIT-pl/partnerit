<script setup lang="ts">
// The question before an agent's tab is closed, or an agent without a tab is ended from the Sessions panel, while
// programs it started still run (agent-programs.ts): it names them.
// Leaving them running loses nothing, so it has the keyboard; Escape and "Back" leave the agent running too. It is the only
// question of that close. While the programs are being closed nothing can be pressed and Escape waits.
import { useI18n } from 'vue-i18n'
import { answerClosing, cancelClosing, closing, runningNames } from '../agent-programs'
import { errorText } from '../text'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import ModalDialog from './ui/ModalDialog.vue'

const { t, te } = useI18n()
</script>

<template>
  <ModalDialog v-if="closing.ask" labelledby="agent-programs-title" describedby="agent-programs-text agent-programs-list" @cancel="cancelClosing()" @dismissed="cancelClosing()">
    <div class="modal-body" data-testid="agent-programs">
      <div class="modal-head">
        <Icon name="appWindow" />
        <h2 id="agent-programs-title">{{ t('programs.title') }}</h2>
      </div>
      <p id="agent-programs-text">{{ t(closing.ask.tab === null ? 'programs.textNoTab' : 'programs.text', { agent: t(`agent.cli.${closing.ask.cli}`) }) }}</p>
      <p id="agent-programs-list" class="programs-names" data-testid="agent-programs-list">{{ runningNames(t, closing.ask.running) }}</p>
      <p class="muted">{{ t('programs.after') }}</p>
      <p v-if="closing.problem" class="message" data-tone="danger" role="alert" data-testid="agent-programs-problem"><Icon name="alert" /><span>{{ errorText(t, te, closing.problem) }}</span></p>
      <div v-if="closing.busy === 'end'" class="core-register-busy" role="status"><LoadingState :label="t('programs.ending')" /><span>{{ t('programs.ending') }}</span></div>
      <div class="actions">
        <button type="button" class="btn" :disabled="closing.busy !== null" data-testid="agent-programs-back" @click="cancelClosing()">{{ t('programs.back') }}</button>
        <ApproveButton own class="btn" :disabled="closing.busy !== null" data-testid="agent-programs-end" @approve="answerClosing('end')">{{ t('programs.end') }}</ApproveButton>
        <button type="button" class="btn btn-primary" autofocus :disabled="closing.busy !== null" data-testid="agent-programs-keep" @click="answerClosing('keep')">{{ t('programs.keep') }}</button>
      </div>
    </div>
  </ModalDialog>
</template>
