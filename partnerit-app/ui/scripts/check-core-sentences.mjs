// The English sentence the core adds to a question (src/core-sentences.ts), compared with the Rust sources: a sentence
// changed there would come back into the question in English unnoticed.
import { readFileSync } from 'node:fs'
import { SU_USED, suText } from '../src/core-sentences.ts'

const wrong = []
const expect = (what, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(`${what}: ${JSON.stringify(got)}, not ${JSON.stringify(want)}`)
}
const read = (path) => readFileSync(new URL(`../../crates/${path}`, import.meta.url), 'utf8')

const su = read('ssh/src/manager.rs')
if (!su.includes(`"${SU_USED}"`)) wrong.push('crates/ssh words the commands that already ran differently')
if (!su.includes('"Password of account {account} on server {host} (su - in session {}){}{}"') || !su.includes('" - {p}"')) wrong.push("crates/ssh builds the text of su's question differently")

const asks = 'Password of account root on server db (su - in session s1)'
expect("su's ordinary question", suText(`${asks} - restart demo`), { text: `${asks} - restart demo`, used: false })
expect('after commands', suText(`${asks}${SU_USED} - restart demo`), { text: `${asks} - restart demo`, used: true })
expect('after commands, without a purpose', suText(`${asks}${SU_USED}`), { text: asks, used: true })
expect("the same words in the agent's purpose stay the agent's", suText(`${asks} - x${SU_USED}`), { text: `${asks} - x${SU_USED}`, used: false })

for (const w of wrong) console.error(`core sentences: ${w}`)
if (wrong.length) process.exit(1)
console.log('core sentences OK: a sentence of the core is said as a warning of its own')
