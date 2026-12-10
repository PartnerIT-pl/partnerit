<script setup lang="ts">
// A filter that is either on or off: a checkbox whose value is "1" in the address when it is on, and absent otherwise.
const model = defineModel<string>({ default: '' })
defineProps<{ label: string; name: string }>()
</script>

<template>
  <div class="field field-check span-2">
    <label class="check"><input v-model="model" type="checkbox" :name="name" true-value="1" false-value="" value="1" /><span>{{ label }}</span></label>
  </div>
</template>
