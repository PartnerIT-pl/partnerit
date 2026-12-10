// Configuration for the `auth` CLI only (`npm run db:auth-schema`): it reads the plugin list from here to generate the Drizzle schema.
import { createAuth } from '../server/lib/auth'

export const auth = createAuth({} as never, {
  production: false,
  databaseUrl: '',
  authSecret: 'cli-generation-only-' + 'x'.repeat(30),
  baseUrl: 'http://127.0.0.1:3000',
  trustProxy: false,
})
