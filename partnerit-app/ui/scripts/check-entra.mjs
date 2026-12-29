// The sign-in with a Microsoft Entra account (job-eblc): every code the RDP client and the core send for it has a text in both
// languages and no text is left over, and the page reads a computer's name, an account and an error number by the core's rules
// (crates/rdp/src/entra.rs, `Device::parse`). Run with `npm run check:entra`.
import { readFileSync } from 'node:fs'
import { ENTRA_PAGE_KEYS } from '../src/entra-page.ts'
import { addressKeys, deviceFrom, errorNumber, isEntraAccount, otherWay } from '../src/entra-rules.ts'

const crates = new URL('../../crates/', import.meta.url)
const read = (f) => readFileSync(new URL(f, crates), 'utf8')
const wrong = []
const same = (what, got, want) => got !== want && wrong.push(`${what}: ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`)

const codes = new Set([...read('rdp/src/entra.rs').matchAll(/=> "(entra_\w+)"/g), ...read('rdp-tools/src/manager.rs').matchAll(/, "(entra_\w+)"\)/g)].map((m) => m[1]))
if (codes.size < 18) wrong.push(`only ${codes.size} codes found in the Rust sources: the pattern of this check no longer fits them`)
for (const l of ['en', 'pl']) {
  const texts = JSON.parse(readFileSync(new URL(`../src/locales/${l}.json`, import.meta.url), 'utf8')).rdp.entra.error
  for (const c of codes) if (!texts[c]) wrong.push(`${l}: rdp.entra.error.${c} is missing`)
  for (const c of Object.keys(texts)) if (!codes.has(c)) wrong.push(`${l}: rdp.entra.error.${c} belongs to no code`)
}

for (const [text, want] of [
  ['srv01', 'srv01'], [' srv01.corp.example. ', 'srv01'], ['SRV_01', 'SRV_01'], ['0000FA4E-0000-4000-8000-000000000001', '0000fa4e-0000-4000-8000-000000000001'],
  ['192.0.2.60', null], ['2001:db8::1', null], ['[2001:db8::1]', null], ['localhost', null], ['LOCALHOST', null], ['127.0.0.1', null], ['', null], ['srv 01', null], ['a'.repeat(64), null],
]) same(`the computer name of "${text}"`, deviceFrom(text), want)
for (const [text, want] of [['tester@example.test', true], ['tester', false], ['LAB\\tester', false], ['LAB\\tester@example.test', false], ['@example.test', false], ['tester@', false], ['a@b@c', false]]) same(`"${text}" as an account`, isEntraAccount(text), want)
same('the number of a refusal', errorNumber('RDP connection to 192.0.2.60:3389 failed: Microsoft Entra sign-in failed: refused (AADSTS53003). Tell the user what failed.'), 'AADSTS53003')
same('the number of the server', errorNumber('the server refused the sign-in with HRESULT 0x80070001. Tell'), '0x80070001')
same('no number', errorNumber('the sign-in was declined'), null)
same('a server that takes only Entra', otherWay('entra_required'), 'entra')
same('a server without Entra', otherWay('entra_not_offered'), 'password')
same('another failure', otherWay('entra_conditional_access'), null)

// The two ways back from the person's own browser: each has its texts, and they name the keys of this computer.
same('the keys on Linux', JSON.stringify(addressKeys('Linux x86_64')), '{"select":"Ctrl+L","copy":"Ctrl+C"}')
same('the keys on Windows', JSON.stringify(addressKeys('Win32')), '{"select":"Ctrl+L","copy":"Ctrl+C"}')
same('the keys on macOS', JSON.stringify(addressKeys('MacIntel')), '{"select":"Cmd+L","copy":"Cmd+C"}')
const view = readFileSync(new URL('../../src-tauri/src/entra_view.rs', import.meta.url), 'utf8')
const steps = readFileSync(new URL('../src/components/EntraBrowserSteps.vue', import.meta.url), 'utf8')
const api = readFileSync(new URL('../src/api.ts', import.meta.url), 'utf8')
for (const way of ['itself', 'paste']) if (!view.includes(`"${way}"`) || !api.includes(`'${way}'`)) wrong.push(`the way back "${way}" is not in entra_view.rs and api.ts alike`)
for (const l of ['en', 'pl']) {
  const { browser, state } = JSON.parse(readFileSync(new URL(`../src/locales/${l}.json`, import.meta.url), 'utf8')).rdp.entra
  if (!/\{program\}/.test(browser.step.allow) || !/#program><span class="entra-program">xdg-open</.test(steps) || !/PartnerIT/.test(browser.step.allow)) wrong.push(`${l}: \`itself\` does not name what the browser asks about`)
  if (!browser.silent || !browser.byHand || !state.browserItself) wrong.push(`${l}: \`itself\` has no way out or no word that it waits`)
  if (!browser.step.close || !/step\.close/.test(steps) || !browser.done.title || !browser.done.text) wrong.push(`${l}: \`itself\` does not say that the browser's page stays and can be closed`)
  if (!/\{select\}.*\{copy\}/.test(browser.step.copy)) wrong.push(`${l}: \`paste\` does not name the keys`)
  if (!/wrongplace/.test(browser.late)) wrong.push(`${l}: \`paste\` does not say how it looks when it was too late`)
}

// PartnerIT's page in the browser: the window sends every text the page has and no other, and the page has the words the server fills.
const html = readFileSync(new URL('../../src-tauri/src/entra_page.html', import.meta.url), 'utf8')
same('the words the server fills', [...new Set([...html.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]))].sort().join(), 'authorize,computer,lang,nonce,texts')
if (/\b(src|srcset)=|url\(|@import|\sstyle=|\son\w+=|localStorage|sessionStorage|cookie/.test(html.replace(/<!--[\s\S]*?-->/g, ''))) wrong.push('entra_page.html loads something, keeps something or has what its CSP refuses')
for (const l of ['en', 'pl']) {
  const { browserPage: page, browser, signIn } = JSON.parse(readFileSync(new URL(`../src/locales/${l}.json`, import.meta.url), 'utf8')).rdp.entra
  same(`${l}: the texts of the page`, Object.keys(page).sort().join(), [...ENTRA_PAGE_KEYS].sort().join())
  same(`${l}: the button of the page`, page.open, signIn)
  if (!browser.step.signIn.includes(page.open)) wrong.push(`${l}: the first step does not name the button of the page`)
}

if (wrong.length) {
  for (const w of wrong) console.error(`FAIL: ${w}`)
  process.exit(1)
}
console.log(`entra sign-in OK: ${codes.size} codes with their texts`)
