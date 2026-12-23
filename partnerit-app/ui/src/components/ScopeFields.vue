<script setup lang="ts">
// Which part of a cluster or of a cloud account belongs to a system (targets.ts `ScopeDraft`). The question is always
// answered: a part that is named, or the whole record as a choice of its own. "A part" comes chosen, so an empty field is
// asked about and never read as "everything" (forms/forms: a group of radio buttons with its own name; the fields of the
// chosen answer follow it).
//
// An Azure subscription has one field more, first: its resource groups, several short values in a token field
// (TokenField.vue, the same as the system groups of a system; job-b3i6). A resource is in the part when it is in one of
// the groups and has every tag; the field's hint says so, since the two lists combine differently (any group, every
// tag). A name that breaks Azure's rule stays in the list, marked, and the error under the field says the rule without
// repeating the name. AWS accounts, Google Cloud projects and clusters have no such field.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { TargetKind } from '../targets-api'
import { MAX_RESOURCE_GROUPS, RESOURCE_GROUP_RULE, scopeWord, type Provider, type ScopeDraft, type ScopeErrors } from '../targets'
import FormField from './ui/FormField.vue'
import TokenField from './ui/TokenField.vue'

const props = defineProps<{ kind: TargetKind; /** The provider of a cloud account; null for a cluster. */ provider?: Provider | null; /** The system's name. */ system: string; errors: ScopeErrors }>()
const draft = defineModel<ScopeDraft>({ required: true })
const emit = defineEmits<{ change: [] }>()
const { t } = useI18n()
const word = computed(() => scopeWord(props.kind, props.provider))
const azure = computed(() => props.kind === 'cloud_account' && props.provider === 'azure')
const groupField = ref<InstanceType<typeof TokenField> | null>(null)

function groupsChanged(values: string[]): void {
  draft.value.groups = values
  emit('change')
}

/** A resource group still being typed is added, so a press of Save does not lose it. */
defineExpose({ commit: () => groupField.value?.commit() })
</script>

<template>
  <fieldset class="host-choices scope-fields" data-testid="scope-fields" :data-kind="kind" :data-provider="kind === 'cluster' ? undefined : (provider ?? 'aws')">
    <legend>{{ t(`targets.scope.legend${word}`, { system }) }}</legend>
    <label class="choice">
      <input type="radio" name="scope" :checked="!draft.whole" data-testid="scope-part" @change="(draft.whole = false), emit('change')" />
      <span>{{ t(`targets.scope.part${word}`) }}</span>
    </label>
    <div v-if="!draft.whole" class="scope-part">
      <FormField v-if="kind === 'cluster'" id="scope-namespaces" :label="t('targets.scope.field.namespaces')" :hint="t('targets.scope.field.listHint')" :error="errors.namespaces" error-testid="scope-namespaces-error">
        <template #default="{ describedby, invalid }">
          <input id="scope-namespaces" v-model="draft.namespaces" class="input" type="text" name="namespaces" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="scope-namespaces" @input="emit('change')" />
        </template>
      </FormField>
      <template v-else>
        <FormField v-if="azure" id="scope-groups" :label="t('targets.scope.field.groups')" :hint="t('targets.scope.field.groupsHint', { system })" :error="errors.groups" error-testid="scope-groups-error">
          <template #default="{ describedby, invalid }">
            <TokenField
              id="scope-groups"
              ref="groupField"
              :model-value="draft.groups"
              :label="t('targets.scope.field.groups')"
              :rule="RESOURCE_GROUP_RULE"
              :max="MAX_RESOURCE_GROUPS"
              caseless
              name="resource-groups"
              :describedby="describedby"
              :invalid="invalid"
              testid="scope-groups"
              @update:model-value="groupsChanged"
            />
          </template>
        </FormField>
        <FormField id="scope-regions" :label="t('targets.scope.field.regions')" :hint="t(azure ? 'targets.scope.field.regionsHintAzure' : 'targets.scope.field.regionsHint')" :error="errors.regions" error-testid="scope-regions-error">
          <template #default="{ describedby, invalid }">
            <input id="scope-regions" v-model="draft.regions" class="input" type="text" name="regions" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="scope-regions" @input="emit('change')" />
          </template>
        </FormField>
        <FormField id="scope-tags" :label="t('targets.scope.field.tags')" :hint="t(azure ? 'targets.scope.field.tagsHintAzure' : 'targets.scope.field.tagsHint')" :error="errors.tags" error-testid="scope-tags-error">
          <template #default="{ describedby, invalid }">
            <input id="scope-tags" v-model="draft.tags" class="input" type="text" name="tags" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="scope-tags" @input="emit('change')" />
          </template>
        </FormField>
      </template>
    </div>
    <label class="choice">
      <input type="radio" name="scope" :checked="draft.whole" data-testid="scope-whole" @change="(draft.whole = true), emit('change')" />
      <span>{{ t(`targets.scope.whole${word}Choice`) }}</span>
    </label>
  </fieldset>
</template>
