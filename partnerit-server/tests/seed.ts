// Test seeding: creates the first administrator with a visibly fake password and enrols TOTP, writing the TOTP secret to
// the file named by the first argument. The product has no such path: real installations use `npm run create-admin`.
import { writeFileSync } from 'node:fs'
import { confirmTotpEnrolment, createAccountWithPassword, startTotpEnrolment } from '../server/lib/accounts'
import { createAuth } from '../server/lib/auth'
import { createDb } from '../server/lib/db'
import { loadEnv } from '../server/lib/env'
import { ADMIN_EMAIL, ADMIN_NAME, ADMIN_PASSWORD } from './lib/fake.mjs'
import { totp } from './lib/totp.mjs'

const out = process.argv[2]
if (!out) throw new Error('usage: tsx tests/seed.ts <file for the TOTP secret>')
const env = loadEnv(false)
const { db, pool } = createDb(env.databaseUrl)
const auth = createAuth(db, env)
await createAccountWithPassword(auth, { email: ADMIN_EMAIL, name: ADMIN_NAME, password: ADMIN_PASSWORD, roles: ['admin'] })
const enrolment = await startTotpEnrolment(auth, ADMIN_EMAIL, ADMIN_PASSWORD)
await confirmTotpEnrolment(auth, enrolment.headers, totp(enrolment.secret))
writeFileSync(out, enrolment.secret + '\n', { mode: 0o600 })
await pool.end()
console.log(`seeded the test administrator ${ADMIN_EMAIL}`)
