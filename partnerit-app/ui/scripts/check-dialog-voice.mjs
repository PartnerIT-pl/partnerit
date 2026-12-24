// A Connect dialog that stays open after a stopped attempt says so itself (src/dialog-voice.ts): the page's own live regions
// are inert under it, and notify.ts keeps an announcement until it closes.
import { readFileSync } from 'node:fs'
import { dialogVoice, formBack } from '../src/dialog-voice.ts'

const wrong = []
const expect = (what, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(`${what}: ${JSON.stringify(got)}, not ${JSON.stringify(want)}`)
}
const read = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), 'utf8')

{
  const said = []
  const timers = []
  const say = dialogVoice((text) => said.push(text), (fn) => timers.push(fn))
  say('Stopped')
  say('Stopped')
  for (const f of timers) f()
  expect('the region is emptied before each text, so the same words are a change', said, ['', '', 'Stopped', 'Stopped'])
}
{
  const order = []
  let uncover
  const run = (stopped) => formBack({ uncovered: (then) => (uncover = then), returned: () => order.push('keyboard'), say: (text) => order.push(text), stopped })
  run('Stopped: demo')
  expect('nothing is said while a question covers the dialog', order, [])
  uncover()
  expect('then the form takes the keyboard and the stop is said', order, ['keyboard', 'Stopped: demo'])
  order.length = 0
  run(null)
  uncover()
  expect('an attempt that failed is not said twice', order, ['keyboard'])
}

const run = read('connect-run.ts')
if (/\bannounce\(/.test(run)) wrong.push('connect-run.ts announces through the page, whose live regions are inert under the open dialog')
if (!/formBack\([^\n]*connect\.run\.stopped/.test(run)) wrong.push('connect-run.ts does not say that the attempt was stopped')
for (const file of ['components/ConnectDialog.vue', 'components/ConnectAddressDialog.vue']) {
  const page = read(file).split('\n<template>')[1]
  // The form and the progress take turns (v-if, v-else); a region inside one of them is not there when the text comes.
  const at = page.indexOf('data-testid="connect-spoken"')
  const turns = page.lastIndexOf('\n      </template>\n')
  if (at < 0 || !/role="status"[^>]*data-testid="connect-spoken"/.test(page)) wrong.push(`${file} has no live region`)
  else if (at < turns) wrong.push(`${file}: the live region goes away with the form`)
}

for (const w of wrong) console.error(`dialog voice: ${w}`)
if (wrong.length) process.exit(1)
console.log('dialog voice OK: a stopped attempt is said in the open dialog, once the form is back')
