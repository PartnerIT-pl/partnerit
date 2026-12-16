<script setup lang="ts">
// The dialogs of issues, one at a time. They stand apart from the Issues view, because a system's page opens them too.
import { closeIssueDialog, issues } from '../issues'
import IssueClose from './IssueClose.vue'
import IssueForm from './IssueForm.vue'
</script>

<template>
  <template v-for="d in issues.dialog ? [issues.dialog] : []" :key="issues.dialogKey">
    <IssueForm v-if="d.kind === 'form'" :issue="d.issue" :prefill="d.prefill" @done="closeIssueDialog()" />
    <IssueClose v-else :issue="d.issue" @done="closeIssueDialog()" />
  </template>
</template>
