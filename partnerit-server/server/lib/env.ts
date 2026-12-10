// Server configuration from the environment. Plain TypeScript with no Nuxt auto-imports, so the migration step, the
// administrator script and the test seeder load it the same way as the running server.
//
// "Production" is decided by the caller (the Nitro plugin passes `!import.meta.dev`), not by NODE_ENV: the built
// server runs with NODE_ENV unset unless the operator sets it, and a secret check keyed on NODE_ENV would be skipped.

export interface Env {
  production: boolean
  databaseUrl: string
  authSecret: string
  baseUrl: string
  /** True when a reverse proxy sets X-Forwarded-For; the rate limiter then uses the address the proxy reports. */
  trustProxy: boolean
}

const WEAK_SECRET_MARKERS = ['change-me', 'changeme', 'default', 'dev-only', 'placeholder', 'example', 'secret-secret']
const DEV_SECRET = 'dev-only-secret-not-for-production-use-0123456789'

export class ConfigError extends Error {}

function isWeakSecret(secret: string): boolean {
  const lower = secret.toLowerCase()
  return secret.length < 32 || WEAK_SECRET_MARKERS.some((marker) => lower.includes(marker)) || /^(.)\1+$/.test(secret)
}

export function loadEnv(production: boolean, source: Record<string, string | undefined> = process.env): Env {
  const databaseUrl = source.DATABASE_URL?.trim() ?? ''
  if (!databaseUrl) throw new ConfigError('DATABASE_URL is not set (for example postgres://user:password@host:5432/dbname).')
  let authSecret = source.AUTH_SECRET?.trim() ?? ''
  if (production && (!authSecret || isWeakSecret(authSecret))) {
    throw new ConfigError(
      'AUTH_SECRET is missing, shorter than 32 characters or a placeholder. Generate one with `openssl rand -base64 32` ' +
        'and keep it stable: it encrypts the signing keys stored in the database.',
    )
  }
  if (!authSecret) {
    console.warn('AUTH_SECRET is not set; using a fixed development secret. Never run this way in production.')
    authSecret = DEV_SECRET
  }
  const baseUrl = (source.BASE_URL?.trim() || 'http://127.0.0.1:3000').replace(/\/+$/, '')
  if (production && !source.BASE_URL?.trim()) throw new ConfigError('BASE_URL is not set (the public address of this server, for example https://login.example.org).')
  const trustProxy = ['1', 'true', 'yes'].includes((source.TRUST_PROXY ?? '').toLowerCase())
  return { production, databaseUrl, authSecret, baseUrl, trustProxy }
}
