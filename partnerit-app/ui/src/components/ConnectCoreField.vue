<script setup lang="ts">
// The core a connection to a typed address or a serial port goes through; only where the window has more than one.
import { useI18n } from 'vue-i18n'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'

const core = defineModel<string | null>({ required: true })
withDefaults(defineProps<{ choices: { id: string | null; label: string }[]; label?: string; hint: string; id?: string }>(), { label: undefined, id: 'connect-core' })
const { t } = useI18n()
</script>

<template>
  <FormField v-if="choices.length > 1" :id="id" :label="label ?? t('connect.dialog.core')" :hint="hint">
    <template #default="{ describedby }">
      <span class="select-wrap">
        <select :id="id" v-model="core" name="core" class="input" :data-testid="id" :aria-describedby="describedby">
          <option v-for="c in choices" :key="c.id ?? ''" :value="c.id">{{ c.label }}</option>
        </select>
        <Icon name="chevronDown" />
      </span>
    </template>
  </FormField>
</template>
