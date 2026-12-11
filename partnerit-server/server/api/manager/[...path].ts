// A GET (or HEAD) to a path under /api/manager that no route answers: a JSON 404 in the API's error shape. Without this
// route the request fell through to the page renderer, which answered with an HTML error page and logged a router warning
// (VUE_ROUTER_R0004). Writing methods are answered earlier, by server/middleware/manager-methods.ts.
export default defineEventHandler((event) => {
  setResponseStatus(event, 404)
  return { v: 1, error: 'not_found', message: 'no such endpoint' }
})
