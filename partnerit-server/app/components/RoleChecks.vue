<script setup lang="ts">
// The roles of an account as a group of checkboxes: an account may hold several. Each role says what it opens, so the
// administrator does not have to remember it. `lockAdmin` is the administrator's own account: the server refuses to
// take the administrator role from it, and the group says so instead of offering it.
const model = defineModel<string[]>({ default: () => [] })
defineProps<{ legend: string; lockAdmin?: boolean; error?: string }>()
const { t } = useI18n()
const label = useLabel()
const id = useId()
</script>

<template>
  <fieldset class="fieldset" :aria-describedby="error ? `${id}-error` : undefined">
    <legend>{{ legend }}</legend>
    <div v-for="role in ROLES" :key="role" class="choice">
      <label class="check">
        <input v-model="model" type="checkbox" name="roles" :value="role" :disabled="lockAdmin && role === 'admin'" :aria-describedby="`${id}-${role}`" />
        <span>{{ label('role', role) }}</span>
      </label>
      <p :id="`${id}-${role}`" class="field-hint">{{ lockAdmin && role === 'admin' ? `${t('users.roleText.admin')} ${t('users.ownAdmin')}` : t(`users.roleText.${role}`) }}</p>
    </div>
    <p v-if="error" :id="`${id}-error`" class="field-error"><AppIcon name="alert" />{{ error }}</p>
  </fieldset>
</template>
