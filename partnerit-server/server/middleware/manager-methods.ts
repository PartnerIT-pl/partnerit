// The manager API reads (GET, HEAD); its one write is PUT /api/manager/settings/ticket-lifetime. Any other writing request
// to a path under /api/manager is answered here with a JSON 405 in the API's error shape. The router has no handler for it,
// and a catch-all route does not help: it only serves a path with no method-specific route, so such a request fell
// through to the page renderer (an HTML 404 and a router warning, VUE_ROUTER_R0004).
const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

export default defineEventHandler((event) => {
  const path = event.path.split('?')[0] ?? ''
  if (path !== '/api/manager' && !path.startsWith('/api/manager/')) return
  if (!WRITE_METHODS.has(event.method)) return
  const settings = path === '/api/manager/settings/ticket-lifetime'
  if (settings && event.method === 'PUT') return
  setResponseStatus(event, 405)
  setResponseHeader(event, 'Allow', settings ? 'GET, HEAD, PUT' : 'GET, HEAD')
  return { v: 1, error: 'method_not_allowed', message: 'this endpoint does not accept that method' }
})
