export default defineEventHandler(async (event) => {
  const state = await inspectDatabase()
  const ok = state.database === 'ok' && state.schema === 'current'
  if (!ok) setResponseStatus(event, 503)
  return { status: ok ? 'ok' : 'degraded', ...state }
})
