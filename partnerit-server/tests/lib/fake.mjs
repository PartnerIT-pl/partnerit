// Visibly fake credentials of the end-to-end test. They exist only here, in the test scripts.
import { createHash } from 'node:crypto'

export const ADMIN_EMAIL = 'admin@example.invalid'
export const ADMIN_PASSWORD = 'test-only-fake-admin-password-1'
export const USER_PASSWORD = 'test-only-fake-user-password-9'
export const ADMIN_NAME = 'Test Administrator (fake)'

// An audit record as the application writes it (crates/audit): the fields in the writer's order, and the record's own
// digest is the SHA-256 of the line up to, not including, the closing `,"<digest field>":"<hex>"}`. The server recomputes
// it at intake. A record without conversation, system, host and session needs them as null (the writer always writes them).
const AUDIT_ORDER = ['v', 'seq', 'prev', 'ts', 'device', 'user', 'conversation', 'system', 'host', 'session', 'kind', 'data']
export function sealAudit(record) {
  const fields = Object.fromEntries(AUDIT_ORDER.map((key) => [key, record[key] ?? null]))
  const body = JSON.stringify(fields).slice(0, -1)
  return { ...fields, hash: createHash('sha256').update(body, 'utf8').digest('hex') }
}
