// The server's own route of /api/auth/* (server/api/auth/[...all].ts) over HTTP on 127.0.0.1, without a build: the few names
// that Nuxt imports by itself are put in place, and the file of the route is served as it is.
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { createApp, defineEventHandler, getRequestIP, getRequestURL, setResponseStatus, toNodeListener, type EventHandler } from 'h3'
import type { Auth } from '../../server/lib/auth'
import type { Db } from '../../server/lib/db'
import type { Env } from '../../server/lib/env'

export async function serveAuthRoute(app: { auth: Auth; db: Db; env: Env }): Promise<{ url: string; close: () => Promise<void> }> {
  Object.assign(globalThis, { defineEventHandler, getRequestIP, getRequestURL, setResponseStatus, getApp: async () => app })
  const route = ((await import('../../server/api/auth/[...all]')) as { default: EventHandler }).default
  const server = createServer(toNodeListener(createApp().use(route)))
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/auth`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  }
}
