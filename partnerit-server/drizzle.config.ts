import { defineConfig } from 'drizzle-kit'

// Used only to generate migrations (`npm run db:generate`); the migration step itself is scripts/migrate.ts.
export default defineConfig({
  dialect: 'postgresql',
  schema: ['./server/db/schema/auth.ts', './server/db/schema/app.ts', './server/db/schema/sync.ts', './server/db/schema/models.ts'],
  out: './drizzle',
  casing: undefined,
})
