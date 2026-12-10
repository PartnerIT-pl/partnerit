<script setup lang="ts">
// An address that is no page. The route exists so that the answer is a plain 404 with the error page (app/error.vue):
// without it the router writes a warning of several lines to the server's log for every unknown address a scanner
// tries. The error is not marked fatal on the server, so nothing is logged there; in the browser (a link to an address
// that does not exist) the same error page is shown.
definePageMeta({ layout: false })
const missing = { statusCode: 404, statusMessage: 'Page not found' }
if (import.meta.server) throw createError(missing)
else showError(missing)
</script>

<template>
  <div />
</template>
