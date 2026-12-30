// `preview-shots.mjs --decisions [--only <text>]`: opens every state of the preview that has a button of
// ui/ApproveButton.vue (`data-decides`; `data-decides-part` when only a part of a form, marked `data-decided`, has to be seen), at 800x600 with 200 % text in Polish, and uses it as a person would. It measures by
// itself what has been on the screen (the lines of text, by what the browser finds at their place), not by asking the
// module that is checked (src/reached.ts). It fails when
//   - a dialog opens scrolled down,
//   - the approving button is not on the screen when the question comes, and no line at the edge of the view leads to it,
//   - the approving button works before every line of the question has been on the screen, or never works,
//   - two buttons of a row say "Show the rest",
//   - the button that refuses waits,
//   - a dialog has a warning that is not whole on the screen and a button that sends the form at once (a plain submit button;
//     the forms of RECORDS are only listed),
//   - in the ordinary window (1280x800, both languages) the button asks for a step although everything is visible,
//   - a deciding button of the source is in none of the states.
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

/** What brings up a question that the address of the preview alone does not. */
export const FIRST = {
  'agent-notab-end': `document.querySelector('[data-testid=agent-end]')?.click()`,
  'decide-programs-kept': `document.querySelector('[data-testid=display-programs-end]')?.click()`,
  'decide-agent-programs': `(() => { const tab = [...document.querySelectorAll('[role=tab]')].find((x) => x.textContent.includes('demo-site')); tab.focus(); tab.dispatchEvent(new KeyboardEvent('keydown', { key: 'Delete', code: 'Delete', bubbles: true, cancelable: true })) })()`,
  'decide-address-split': `(() => { document.querySelector('[data-testid=kb-item-menu]').click(); setTimeout(() => document.querySelector('[data-testid=kb-address-split]').click(), 100) })()`,
}

/** Questions that no picture of the preview shows: only a press brings them up (FIRST). */
export const EXTRA = [
  ['decide-programs-kept', 'tab=1&panel=sessions&programs=kept'],
  ['decide-agent-programs', 'tab=1&programs=running'],
  ['decide-link-several', 'view=kb&targets=on&kbsel=shop&targetdo=link-question&targetq=several'],
  ['decide-address-split', 'view=kb&kbsel=web01&kbaddresses=2'],
]

/** Forms that only record something, or that the core refuses with the same words: their button is listed, not refused. */
const RECORDS = {
  'host-form-save': 'saves a record',
  'host-submit': 'saves a record',
  'access-entry-save': 'saves a record; connecting shows the warning again',
  'target-link-ok': 'the warning is about a file that is not in the list',
  'agent-start-submit': 'the core refuses the start itself',
}

const PAGE = `(() => {
  const BESIDE = 'button, select, textarea, script, style, .actions, .hold-decision, .time-left, .visually-hidden, [hidden]'
  const REGIONS = '.access-delete, .access-entry, .hold, .handover-card, .modal-body, .core-setup'
  const seen = new WeakMap()
  const DECIDES = '[data-decides], [data-decides-part]'
  const regionOf = (b) => b.matches('[data-decides-part]') ? b.closest('dialog')?.querySelector('[data-decided]') : b.closest('.prompt-question') ?? b.closest(REGIONS)
  const modal = () => [...document.querySelectorAll('dialog:modal')].filter((d) => getComputedStyle(d).visibility !== 'hidden').pop()
  const shown = (e) => e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden'
  const buttons = () => [...(modal() ?? document).querySelectorAll(DECIDES)].filter(shown)
  const texts = (region) => {
    const out = []
    const walk = document.createTreeWalker(region, NodeFilter.SHOW_TEXT)
    for (let n = walk.nextNode(); n; n = walk.nextNode()) {
      const e = n.parentElement
      if (!n.nodeValue.trim() || e.closest(BESIDE) || (e.closest('details:not([open])') && !e.closest('summary'))) continue
      const range = document.createRange()
      range.selectNodeContents(n)
      const rects = [...range.getClientRects()].filter((r) => r.width > 1 && r.height > 1)
      if (rects.length) out.push({ n, e, rects })
    }
    return out
  }
  const look = (region) => {
    let missing = 0, first = ''
    for (const { n, e, rects } of texts(region)) {
      const s = seen.get(n) ?? new Set()
      seen.set(n, s)
      rects.forEach((r, i) => {
        const x = Math.min(innerWidth - 1, Math.max(0, r.left + r.width / 2))
        const on = (y) => { const at = document.elementFromPoint(x, y); return at && (at === e || e.contains(at) || at.contains(e) || at.closest('label, summary') === e.closest('label, summary') && e.closest('label, summary')) && !at.closest('.actions, .hold-decision') }
        if (on(r.top + r.height * 0.25) && on(r.top + r.height * 0.75)) s.add(i)
        if (!s.has(i)) { missing++; first ||= n.nodeValue.trim().slice(0, 60) }
      })
    }
    return { missing, first }
  }
  window.__decide = {
    list: () => buttons().map((b) => b.dataset.testid),
    /** The buttons that send a form at once although a warning in their dialog is not whole on the screen. */
    plain: () => {
      const warning = [...(modal()?.querySelectorAll('.message[data-tone=warning]') ?? [])].filter(shown).map((w) => ({ id: w.dataset.testid ?? '', ...look(w) })).find((w) => w.missing)
      if (!warning) return []
      return [...modal().querySelectorAll('button[type=submit]:is(.btn-primary, .btn-danger)')].filter((b) => shown(b) && !b.matches(DECIDES) && !b.disabled).map((b) => ({ testid: b.dataset.testid, warning }))
    },
    state: (i) => {
      const b = buttons()[i]
      if (!b) return { gone: true }
      const region = regionOf(b)
      const dialog = b.closest('dialog')
      const tops = dialog ? [dialog, ...dialog.querySelectorAll('.modal-body, .modal-scroll, .prompt-question')].map((e) => e.scrollTop) : []
      const safe = [...(b.closest('.actions')?.querySelectorAll('button:not([data-decides])') ?? [])].filter((x) => x.getClientRects().length)
      // A question inside a longer dialog (a step of the wizard) begins at the top of what scrolls.
      const outer = dialog && region ? region.parentElement.closest('dialog, .modal-body') : null
      const box = b.getBoundingClientRect()
      const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2)
      // An entry of a list, or a question that was scrolled past, is not a question that has just come.
      const scroller = region?.closest('.side-panel, .main-view')
      const elsewhere = b.closest('.access-entry') || (scroller && region.getBoundingClientRect().bottom <= scroller.getBoundingClientRect().top)
      return { there: Boolean(elsewhere || (hit && b.contains(hit))), part: b.matches('[data-decides-part]'), nested: Boolean(outer?.matches('.modal-body')), asked: outer ? Math.round(region.getBoundingClientRect().top - outer.getBoundingClientRect().top) : 0, testid: b.dataset.testid, step: b.dataset.step ?? '', waits: Boolean(b.dataset.settling), off: b.disabled || b.getAttribute('aria-disabled') === 'true', top: Math.max(0, ...tops), title: dialog ? (() => { const h = dialog.querySelector('h2')?.getBoundingClientRect(); return h ? h.top - dialog.getBoundingClientRect().top : 0 })() : 0, safeWaits: safe.filter((x) => x.disabled || x.getAttribute('aria-disabled') === 'true').map((x) => x.dataset.testid), region: Boolean(region), ...(region ? look(region) : { missing: 0, first: '' }) }
    },
    press: (i) => buttons()[i].click(),
    calls: () => window.__preview.calls.length,
  }
  // What is on the screen as the questions come counts for each of them, also when the button of another one is used first.
  for (const b of buttons()) { const region = regionOf(b); if (region) look(region) }
})()`

/** The test ids of the deciding buttons in the source, as patterns (a test id built from an expression counts for each part). */
function inSource(ui) {
  const ids = new Set()
  const dir = join(ui, 'src/components')
  for (const f of readdirSync(dir).filter((x) => x.endsWith('.vue'))) {
    for (const m of readFileSync(join(dir, f), 'utf8').matchAll(/<ApproveButton[^>]*?(?:data-testid="([^"]+)"|:data-testid="[^"]*?'([\w-]+)'\s*:\s*'([\w-]+)'")/g)) for (const id of m.slice(1)) if (id) ids.add(id)
  }
  return ids
}

export async function decisions({ ui, views, only, setup, open, evaluate, sleep, shot }) {
  const failures = []
  const fail = (name, what) => {
    failures.push(name)
    console.log(`FAIL: ${name}: ${what}`)
  }
  const wanted = [...EXTRA, ...views].filter(([name]) => !only || only.split(',').some((part) => name.includes(part)))
  const small = []
  const found = new Set()
  const settle = async (i) => {
    let s
    for (let n = 0; n < 40; n++) {
      s = await evaluate(`window.__decide.state(${i})`)
      if (s.gone || !s.waits) return s
      await sleep(50)
    }
    return s
  }
  await setup({ width: 800, height: 600, scale: 2 })
  for (const [name, query] of wanted) {
    try {
      await open(`${query}&lang=pl`)
    } catch (e) {
      fail(name, String(e.message ?? e).split('\n')[0])
      continue
    }
    if (FIRST[name]) {
      await evaluate(FIRST[name])
      await sleep(300)
    }
    // Here the preview has read the question and chosen an answer (the state before it is among EXTRA).
    if (query.includes('targetdo=link-answered')) continue
    // The state that only pictures the moment before a press is not used here.
    if (query.includes('settling=1')) continue
    // The preview has read and pressed the question already, to show what comes after: the state before it is checked.
    if (/-(refused|wrong|done|busy|typed|sending|failed|failed-long|unfinished|not-ready|not-recorded|timeout|gone|gone-ssh|unsigned|su|consent|credentials|declined|unavailable|add-uac|downloading|installing|installing-win|restart-waiting|tab-window|command-window|failed-signature|failed-cancelled)$/.test(name)) continue
    await evaluate(PAGE)
    // "Remove anyway" was pressed by the preview, which had read the question first (it is checked in the states before the press),
    // and the command runs: what is measured from here on says nothing about the press. The button must be off.
    if (/-forced$/.test(name)) {
      const s = await evaluate('window.__decide.state(0)')
      if (s.gone || !s.off || s.step === 'show') fail(`${name} ${s.testid}`, 'the button works while its command runs')
      else console.log(`PASS: ${name} ${s.testid}: off while its command runs`)
      continue
    }
    for (const p of await evaluate('window.__decide.plain()')) {
      if (RECORDS[p.testid]) console.log(`# ${name} ${p.testid}: the warning ${p.warning.id} is not whole on the screen (${RECORDS[p.testid]})`)
      else fail(`${name} ${p.testid}`, `works while the warning ${p.warning.id} is not whole on the screen: "${p.warning.first}"`)
    }
    const twice = await evaluate(`[...document.querySelectorAll('.actions, .hold-decision')].filter((row) => [...row.querySelectorAll('[data-step=show]')].filter((b) => b.getClientRects().length).length > 1).map((row) => row.querySelector('[data-step=show]').dataset.testid)`)
    if (twice.length) fail(`${name} ${twice}`, 'two buttons of a row say "Show the rest"')
    const list = await evaluate('window.__decide.list()')
    if (!list.length) continue
    small.push([name, query])
    // A second answer of the same row comes when everything was seen: the list is read again after each button.
    for (let i = 0, ids = list; i < ids.length; i++, ids = await evaluate('window.__decide.list()')) {
      const id = ids[i]
      found.add(id)
      const at = `${name} ${id}`
      let s = await settle(i)
      if (i === 0 && !s.gone && !s.there) {
        const leads = await evaluate(`(() => { const b = document.querySelector('[data-testid=host-question-below]'); if (!b?.getClientRects().length) return false; const r = b.getBoundingClientRect(); const seen = b.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)); if (seen) b.click(); return seen })()`)
        await sleep(300)
        s = await settle(i)
        if (!leads || !s.there) fail(at, 'the button is not on the screen when the question comes, and nothing leads to it')
      }
      // A form the person fills in opens at the field that has the keyboard.
      if (i === 0 && !s.nested && !s.part && (s.top > 1 || s.title < 0)) fail(at, `opens scrolled down by ${s.top} px (title at ${s.title})`)
      if (i === 0 && s.nested && !s.part && s.asked < 0) fail(at, `the question opens cut at its top by ${-s.asked} px`)
      if (s.safeWaits.length && !/busy|restarting/.test(name)) fail(at, `the refusal waits: ${s.safeWaits}`)
      if (!s.region) {
        fail(at, 'the button is in no card or dialog the rule knows')
        continue
      }
      let presses = 0
      const before = s
      while (s.step === 'show' && presses < 25) {
        const calls = await evaluate('window.__decide.calls()')
        await evaluate(`window.__decide.press(${i})`)
        await sleep(60)
        s = await settle(i)
        presses++
        if (s.gone) {
          fail(at, '"Show the rest" decided something')
          break
        }
        if ((await evaluate('window.__decide.calls()')) > calls) console.log(`# ${at}: a command ran while the rest was shown (${await evaluate('window.__preview.calls.at(-1).cmd')})`)
      }
      if (s.gone) continue
      if (s.step === 'show') fail(at, `still not reached after ${presses} presses: "${s.first}"`)
      else if (s.missing) fail(at, `works although ${s.missing} line(s) were never on the screen: "${s.first}"`)
      else console.log(`PASS: ${at}: ${before.missing ? `${before.missing} line(s) out of view, ${presses} press(es)` : presses ? `${presses} press(es)` : 'all in view'}`)
      if (shot && i === 0 && process.argv.includes('--shots')) await shot(`decide-${name}`)
    }
  }
  for (const lang of ['en', 'pl']) {
    await setup({ width: 1280, height: 800 })
    for (const [name, query] of small) {
      try {
        await open(`${query}&lang=${lang}`)
      } catch (e) {
        fail(`${name} (${lang}, 1280x800)`, String(e.message ?? e).split('\n')[0])
        continue
      }
      if (FIRST[name]) {
        await evaluate(FIRST[name])
        await sleep(300)
      }
      await evaluate(PAGE)
      for (const [i] of (await evaluate('window.__decide.list()')).entries()) {
        const s = await evaluate(`window.__decide.state(${i})`)
        if (s.step !== 'show') continue
        if (s.missing) console.log(`# ${name} ${s.testid} at 1280x800 (${lang}): ${s.missing} line(s) out of view: "${s.first}"`)
        else fail(`${name} ${s.testid}`, `asks for a step at 1280x800 (${lang}) although everything is visible`)
      }
    }
  }
  const missing = only ? [] : [...inSource(ui)].filter((id) => !found.has(id))
  for (const id of missing) fail(id, 'no state of the preview shows this deciding button')
  console.log(failures.length ? `decisions: ${failures.length} failure(s)` : `decisions: all checks passed (${small.length} states, ${found.size} buttons)`)
  return failures.length
}
