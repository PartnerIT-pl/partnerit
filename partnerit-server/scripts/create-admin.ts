// `npm run create-admin`: creates the first administrator. The password is read from the terminal without echo; it is
// never taken from an argument or from the environment. The script prints the TOTP enrolment for the account and
// asks for the first code to confirm it.
import { createInterface } from 'node:readline/promises'
import { createAuth } from '../server/lib/auth'
import { confirmTotpEnrolment, createAccountWithPassword, startTotpEnrolment } from '../server/lib/accounts'
import { MIN_PASSWORD_LENGTH } from '../server/lib/constants'
import { createDb } from '../server/lib/db'
import { loadEnv } from '../server/lib/env'
import { checkSchema } from '../server/lib/schema-check'
import { readFileSync } from 'node:fs'

/** Reads a line from the terminal with echo switched off. Refuses to run without a terminal. */
function readSecret(prompt: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const stdin = process.stdin
    if (!stdin.isTTY || typeof stdin.setRawMode !== 'function') {
      reject(new Error('This script needs an interactive terminal: the password is read without echo and cannot be piped in.'))
      return
    }
    process.stdout.write(prompt)
    let value = ''
    stdin.setRawMode(true)
    stdin.resume()
    stdin.setEncoding('utf8')
    const onData = (chunk: string) => {
      for (const char of chunk) {
        if (char === '\r' || char === '\n' || char === '\u0004') {
          stdin.setRawMode(false)
          stdin.pause()
          stdin.off('data', onData)
          process.stdout.write('\n')
          resolve(value)
          return
        }
        if (char === '\u0003') {
          stdin.setRawMode(false)
          process.stdout.write('\n')
          process.exit(130)
        }
        if (char === '\u007f' || char === '\b') value = value.slice(0, -1)
        else value += char
      }
    }
    stdin.on('data', onData)
  })
}

async function main() {
  const env = loadEnv(process.env.NODE_ENV === 'production')
  const { db, pool } = createDb(env.databaseUrl)
  const journal = JSON.parse(readFileSync(new URL('../drizzle/meta/_journal.json', import.meta.url), 'utf8')).entries
  const state = await checkSchema(db, journal)
  if (!state.ok) throw new Error(state.reason)
  const auth = createAuth(db, env)

  const rl = createInterface({ input: process.stdin, output: process.stdout })
  const email = (await rl.question('Administrator e-mail address: ')).trim()
  const name = (await rl.question('Display name: ')).trim() || email
  rl.close()
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw new Error('That does not look like an e-mail address.')
  const password = await readSecret(`Password (at least ${MIN_PASSWORD_LENGTH} characters, not shown): `)
  if (password.length < MIN_PASSWORD_LENGTH) throw new Error(`The password must have at least ${MIN_PASSWORD_LENGTH} characters.`)
  if ((await readSecret('Repeat the password: ')) !== password) throw new Error('The passwords differ.')

  await createAccountWithPassword(auth, { email, name, password, roles: ['admin'] })
  const enrolment = await startTotpEnrolment(auth, email, password)
  console.log('\nAdd this account to an authenticator application (enter the key manually or open the address):')
  console.log(`  key:     ${enrolment.secret}`)
  console.log(`  address: ${enrolment.totpUri}`)
  // The account exists now; TOTP counts as enrolled only after the first valid code. Three tries, then the operator
  // starts again (delete the half-created user in the database or sign in at /setup).
  let confirmed = false
  for (let attempt = 1; attempt <= 3 && !confirmed; attempt++) {
    const rl2 = createInterface({ input: process.stdin, output: process.stdout })
    const code = (await rl2.question('\nCurrent 6-digit code from the application: ')).trim()
    rl2.close()
    try {
      await confirmTotpEnrolment(auth, enrolment.headers, code)
      confirmed = true
    } catch {
      console.log('That code was not accepted.')
    }
  }
  if (!confirmed) throw new Error(`The account ${email} was created but TOTP was not confirmed. Sign in at ${env.baseUrl}/setup with the password to finish enrolling.`)
  console.log(`\nAdministrator ${email} is ready. Sign in at ${env.baseUrl}/login.`)
  await pool.end()
}

main().catch((error) => {
  console.error(`create-admin failed: ${(error as Error).message}`)
  process.exit(1)
})
