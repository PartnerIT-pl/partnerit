<script setup lang="ts">
// Which part of a cluster or of a cloud account belongs to a system (targets.ts `ScopeDraft`). The question is always
// answered: a part that is named, or the whole record as a choice of its own. "A part" comes chosen, so an empty field is
// asked about and never read as "everything" (forms/forms: a group of radio buttons with its own name; the fields of the
// chosen answer follow it).
import { useI18n } from 'vue-i18n'
import type { TargetKind } from '../targets-api'
import type { ScopeDraft, ScopeErrors } from '../targets'
import FormField from './ui/FormField.vue'

defineProps<{ kind: TargetKind; /** The system's name. */ system: string; errors: ScopeErrors }>()
const draft = defineModel<ScopeDraft>({ required: true })
const emit = defineEmits<{ change: [] }>()
const { t } = useI18n()
</script>

<template>
  <fieldset class="host-choices scope-fields" data-testid="scope-fields" :data-kind="kind">
    <legend>{{ t(kind === 'cluster' ? 'targets.scope.legendCluster' : 'targets.scope.legendAccount', { system }) }}</legend>
    <label class="choice">
      <input type="radio" name="scope" :checked="!draft.whole" data-testid="scope-part" @change="(draft.whole = false), emit('change')" />
      <span>{{ t(kind === 'cluster' ? 'targets.scope.partCluster' : 'targets.scope.partAccount') }}</span>
    </label>
    <div v-if="!draft.whole" class="scope-part">
      <FormField v-if="kind === 'cluster'" id="scope-namespaces" :label="t('targets.scope.field.namespaces')" :hint="t('targets.scope.field.listHint')" :error="errors.namespaces" error-testid="scope-namespaces-error">
        <template #default="{ describedby, invalid }">
          <input id="scope-namespaces" v-model="draft.namespaces" class="input" type="text" name="namespaces" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="scope-namespaces" @input="emit('change')" />
        </template>
      </FormField>
      <template v-else>
        <FormField id="scope-regions" :label="t('targets.scope.field.regions')" :hint="t('targets.scope.field.regionsHint')" :error="errors.regions" error-testid="scope-regions-error">
          <template #default="{ describedby, invalid }">
            <input id="scope-regions" v-model="draft.regions" class="input" type="text" name="regions" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="scope-regions" @input="emit('change')" />
          </template>
        </FormField>
        <FormField id="scope-tags" :label="t('targets.scope.field.tags')" :hint="t('targets.scope.field.tagsHint')" :error="errors.tags" error-testid="scope-tags-error">
          <template #default="{ describedby, invalid }">
            <input id="scope-tags" v-model="draft.tags" class="input" type="text" name="tags" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="scope-tags" @input="emit('change')" />
          </template>
        </FormField>
      </template>
    </div>
    <label class="choice">
      <input type="radio" name="scope" :checked="draft.whole" data-testid="scope-whole" @change="(draft.whole = true), emit('change')" />
      <span>{{ t(kind === 'cluster' ? 'targets.scope.wholeClusterChoice' : 'targets.scope.wholeAccountChoice') }}</span>
    </label>
  </fieldset>
</template>
