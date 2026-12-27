<script setup lang="ts">
// The hosts of a question that are outside the agent's workspace: where the agent works, and for each host its systems and
// its workspaces, with their whole paths. Names of this core's registry, shown only to the person.
import { useI18n } from 'vue-i18n'
import PlainText from './ui/PlainText.vue'
import { pathText } from '../workspace-scope'
import type { Outside, OutsideHost } from '../workspace-questions'

defineProps<{ of: Outside }>()
const { t } = useI18n()
const place = (h: OutsideHost) => [h.systems.length ? t(h.systems.length > 1 ? 'sessions.systems' : 'sessions.system', { system: h.systems[0], systems: h.systems.join(', ') }) : '', h.workspaces.length ? h.workspaces.map(pathText).join(', ') : t('workspaces.none')].filter(Boolean).join(' · ')
</script>

<template>
  <dl class="facts" data-testid="outside-hosts" :data-count="of.hosts.length">
    <dt>{{ t('workspaces.ask.agentIn') }}</dt>
    <dd data-testid="outside-agent-workspace"><PlainText :text="pathText(of.agent_workspace) || t('workspaces.deletedOne')" /></dd>
    <template v-for="h in of.hosts" :key="h.id">
      <dt>{{ t('issues.field.host') }}</dt>
      <dd data-testid="outside-host" :data-host="h.id"><strong><PlainText :text="h.name" /></strong><span class="muted outside-place"><PlainText :text="place(h)" /></span></dd>
    </template>
  </dl>
</template>
