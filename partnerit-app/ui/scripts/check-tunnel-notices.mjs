// What the Sessions panel says about the tunnel of a web session (src/web-ways.ts, job-kti1), over every code the cores send,
// every kind of tunnel and both languages: a code has a text of its own, the text names the program that runs the tunnel and
// no other, and nothing is left unfilled. And the short time a restart is told about, with a core whose clock differs.
// Needs a Node that runs TypeScript files (22.18 or later).
import { readFileSync } from 'node:fs'
import { noteRestarts, RESTART_SHOWN_MS, restartShown, tunnelEndText, TUNNEL_PROGRAM, tunnelRestartText } from '../src/web-ways.ts'
import { givenBack, isKept, userHasControl } from '../src/session-control.ts'

// crates/services/src/sessions.rs `WebTunnelState`: the codes of every tool, and those of one.
const COMMON = ['tool_missing', 'login_expired', 'needs_person', 'unreachable', 'failed', 'port_taken', 'ended', 'start_failed', 'not_found', 'not_allowed', 'forward_failed', 'no_tunnel']
const CODES = {
  ssh: [],
  kubernetes: COMMON,
  aws_ssm: [...COMMON, 'plugin_missing', 'target_not_connected', 'invalid_target', 'invalid_document'],
  gcp_iap: [...COMMON, 'iap_backend_unreachable', 'iap_not_allowed'],
  azure_bastion: [...COMMON, 'extension_missing', 'bastion_no_native_client', 'bastion_not_allowed', 'bad_target'],
}
let failed = 0
let checked = 0
const expect = (ok, what, got) => {
  checked++
  if (ok) return
  failed++
  console.error(`FAIL: ${what}: ${got}`)
}
const STATE = { state: 'open', restarts: 0, restart_limit: null, restart_window_secs: null, restart_reason: null, restarted_at_ms: null, reason: null, cause: null, ended_at_ms: null }

for (const lang of ['en', 'pl']) {
  const catalogue = JSON.parse(readFileSync(new URL(`../src/locales/${lang}.json`, import.meta.url), 'utf8'))
  const find = (key) => key.split('.').reduce((o, k) => o?.[k], catalogue)
  const te = (key) => typeof find(key) === 'string'
  const t = (key, named = {}) => (te(key) ? find(key).replace(/\{(\w+)\}/g, (m, n) => (named[n] === undefined || named[n] === '' ? m : String(named[n]))) : `<${key}>`)
  const unknown = t('web.tunnel.why.unknown', { program: 'P', code: 'C' }).split('P')[1].split('C')[0]
  for (const [kind, codes] of Object.entries(CODES)) {
    const r = { kind, through: 'the-binding', remote: '' }
    const others = Object.entries(TUNNEL_PROGRAM).filter(([k, p]) => k !== kind && p !== 'ssh').map(([, p]) => p)
    const right = (text, what) => {
      expect(!/[<>{}]/.test(text), `${lang}, ${what}: every word is filled in`, text)
      // "aws sso login" and "az extension" are the tunnel's own program; "AWS" and "Azure" are the clouds.
      for (const p of others) expect(!new RegExp(`(^|[^\\w-])${p}([^\\w-]|$)`).test(text), `${lang}, ${what}: names ${p}`, text)
    }
    for (const code of codes) {
      for (const [what, state] of [
        ['failed', { ...STATE, state: 'failed', reason: code }],
        ['exhausted', { ...STATE, state: 'ended', restarts: 3, restart_limit: 3, restart_window_secs: 120, reason: 'restarts_exhausted', cause: code }],
        ['restart failed', { ...STATE, state: 'ended', restarts: 1, restart_limit: 3, restart_window_secs: 120, reason: 'restart_failed', cause: code }],
      ]) {
        const text = tunnelEndText(t, te, r, state)
        right(text, `${kind}, ${what}, ${code}`)
        expect(!text.includes(unknown), `${lang}, ${kind}, ${what}: ${code} has a text of its own`, text)
      }
    }
    for (const [what, state] of [
      ['ended', { ...STATE, state: 'ended', reason: 'ended' }],
      ['exhausted, no numbers', { ...STATE, state: 'ended', reason: 'restarts_exhausted' }],
      ['ended, a reason not known', { ...STATE, state: 'ended', reason: 'new_reason' }],
      ['failed, no reason', { ...STATE, state: 'failed' }],
    ])
      if (kind !== 'ssh' || what.startsWith('ended')) right(tunnelEndText(t, te, r, state), `${kind}, ${what}`)
    const said = tunnelEndText(t, te, r, { ...STATE, state: 'failed', reason: 'new_code' })
    right(said, `${kind}, a code not known`)
    expect(said.includes('new_code') && said.includes(TUNNEL_PROGRAM[kind]), `${lang}, ${kind}: a code that is not known is named`, said)
    if (kind !== 'ssh') {
      const again = tunnelRestartText(t, kind, { ...STATE, restarts: 2, restart_limit: 3, restart_window_secs: 120, restarted_at_ms: 1 }, '14:05')
      right(again, `${kind}, a restart`)
      expect([TUNNEL_PROGRAM[kind], '14:05', '2', '3'].every((x) => again.includes(x)), `${lang}, ${kind}: a restart names its program, time and numbers`, again)
    }
  }
}

// ---- the short time of a restart: `now` is this page's clock, the core's is an hour ahead or behind
const open = (at, n = at === null ? 0 : 1) => [{ key: 's', state: { ...STATE, restarts: n, restarted_at_ms: at } }]
for (const skew of [-3_600_000, 0, 3_600_000]) {
  const seen = new Map()
  const wall = 1_700_000_000_000
  noteRestarts(seen, open(null), 1000, wall)
  expect(!restartShown(seen, 's', 1000), `skew ${skew}: no restart, no word of one`, 'shown')
  noteRestarts(seen, open(wall + skew + 5000), 6000, wall + 5000)
  expect(restartShown(seen, 's', 6000) && restartShown(seen, 's', 6000 + RESTART_SHOWN_MS - 1), `skew ${skew}: a restart is told about when it comes`, 'not shown')
  noteRestarts(seen, open(wall + skew + 5000), 20_000, wall + 19_000)
  expect(!restartShown(seen, 's', 6000 + RESTART_SHOWN_MS), `skew ${skew}: and only for a short time, whatever else changes in the row`, 'shown')
  noteRestarts(seen, open(wall + skew + 90_000, 2), 91_000, wall + 90_000)
  expect(restartShown(seen, 's', 92_000), `skew ${skew}: the next one again`, 'not shown')
  noteRestarts(seen, [], 93_000, wall + 92_000)
  expect(seen.size === 0, `skew ${skew}: a session that is gone is forgotten`, seen.size)
}
const late = new Map()
noteRestarts(late, open(1_700_000_000_000), 100_000, 1_700_000_060_000)
expect(!restartShown(late, 's', 100_000), 'a restart of a minute ago found with the row is over', 'shown')

// ---- the kept rows, and who gave a session back
const gone = (state, tunnel_state, kind = 'web') => ({ kind, state, web: { tunnel_state }, person: { custody: 'yours' } })
expect(isKept(gone('ENDED', { state: 'ended' })) && isKept(gone('ENDED', { state: 'failed' })), 'a session that is gone with its tunnel is kept', 'not kept')
expect(!isKept(gone('ENDED', null)) && !isKept(gone('ENDED', undefined)) && !isKept(gone('READY', { state: 'open' })) && !isKept(undefined), 'a row of an older core, and an open session, are not', 'kept')
expect(!userHasControl(gone('ENDED', { state: 'ended' })) && userHasControl(gone('PAUSED', { state: 'open' })), 'nobody has control of a kept one', 'control')
const agent = { kind: 'agent', id: 'conv-dem' }
const mine = (delegate) => [{ key: 'k', name: 'user-web01', delegate }]
const held = new Map()
expect(givenBack(held, mine(agent)).length === 0 && givenBack(held, mine(null))[0]?.agent === agent && givenBack(held, mine(null)).length === 0, 'a session given back is told about once', 'other')
givenBack(held, mine(agent))
givenBack(held, [])
expect(givenBack(held, mine(null)).length === 0, 'a later session of the same name was given back by nobody', 'told')

if (failed) process.exit(1)
console.log(`tunnel notices OK: ${checked} checks`)
