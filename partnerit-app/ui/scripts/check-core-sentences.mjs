// The English sentences the core adds to a question (src/core-sentences.ts), compared with the Rust sources: a sentence
// changed there would come back into the question in English unnoticed.
import { readFileSync } from 'node:fs'
import { CERTIFICATES_UNREAD, certificateError, SU_USED, suText } from '../src/core-sentences.ts'

const wrong = []
const expect = (what, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(`${what}: ${JSON.stringify(got)}, not ${JSON.stringify(want)}`)
}
const read = (path) => readFileSync(new URL(`../../crates/${path}`, import.meta.url), 'utf8')

if (!read('web-tools/src/manager.rs').includes(`"${CERTIFICATES_UNREAD}"`)) wrong.push('crates/web-tools words the unread certificates differently')
const su = read('ssh/src/manager.rs')
if (!su.includes(`"${SU_USED}"`)) wrong.push('crates/ssh words the commands that already ran differently')
if (!su.includes('"Password of account {account} on server {host} (su - in session {}){}{}"') || !su.includes('" - {p}"')) wrong.push("crates/ssh builds the text of su's question differently")

expect('an ordinary certificate error', certificateError('ERR_CERT_AUTHORITY_INVALID'), { name: 'ERR_CERT_AUTHORITY_INVALID', unread: false })
expect('with the unread certificates', certificateError(`ERR_CERT_DIFFERS_FROM_CHECK${CERTIFICATES_UNREAD}`), { name: 'ERR_CERT_DIFFERS_FROM_CHECK', unread: true })
expect('no error', certificateError(null), { name: '', unread: false })
const asks = 'Password of account root on server db (su - in session s1)'
expect("su's ordinary question", suText(`${asks} - restart demo`), { text: `${asks} - restart demo`, used: false })
expect('after commands', suText(`${asks}${SU_USED} - restart demo`), { text: `${asks} - restart demo`, used: true })
expect('after commands, without a purpose', suText(`${asks}${SU_USED}`), { text: asks, used: true })
expect("the same words in the agent's purpose stay the agent's", suText(`${asks} - x${SU_USED}`), { text: `${asks} - x${SU_USED}`, used: false })

for (const w of wrong) console.error(`core sentences: ${w}`)
if (wrong.length) process.exit(1)
console.log('core sentences OK: two sentences of the core are said as warnings of their own')
