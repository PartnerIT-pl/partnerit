<script setup lang="ts">
// The top of a view: where it is (breadcrumbs on a detail view), its one heading, the links between the views of a
// section, and the actions of the view. The heading is also the title of the browser tab, and it takes the focus after
// a move between views, so a keyboard or screen-reader user starts at the new content.
import type { RouteLocationRaw } from 'vue-router'

const props = defineProps<{
  title: string
  /** The title of the browser tab when it should differ from the heading (a long identifier). */
  tab?: string
  crumbs?: Array<{ to: RouteLocationRaw; label: string }>
  /** The views of the section this view belongs to. */
  section?: { label: string; views: Array<{ to: string; label: string }> }
  lead?: string
}>()
const { t } = useI18n()
const route = useRoute()
useHead({ title: () => props.tab ?? props.title })
</script>

<template>
  <header class="page-head">
    <nav v-if="crumbs?.length" class="breadcrumbs" :aria-label="t('shell.breadcrumbs')">
      <ol>
        <li v-for="crumb in crumbs" :key="crumb.label"><NuxtLink :to="crumb.to">{{ crumb.label }}</NuxtLink></li>
        <li><a :href="route.fullPath" aria-current="page">{{ tab ?? title }}</a></li>
      </ol>
    </nav>
    <div class="page-title">
      <h1 id="page-title" tabindex="-1">{{ title }}</h1>
      <slot name="state" />
      <div v-if="$slots.actions" class="page-actions"><slot name="actions" /></div>
    </div>
    <p v-if="lead" class="page-lead">{{ lead }}</p>
    <nav v-if="section" class="section-nav" :aria-label="section.label">
      <ul>
        <li v-for="view in section.views" :key="view.to">
          <NuxtLink :to="view.to" :aria-current="route.path === view.to ? 'page' : undefined">{{ view.label }}</NuxtLink>
        </li>
      </ul>
    </nav>
  </header>
</template>
