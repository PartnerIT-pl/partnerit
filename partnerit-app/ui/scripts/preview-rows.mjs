// `preview-shots.mjs --rows [--only <text>]`: opens every state of the preview that shows a dialog or a question of a tab, in
// Polish and in English, and looks at the row of buttons that ends it. In an ordinary window (1280x800 and 1000x700 at
// 100 % text) the buttons stand on one line: they may break only where the room is really missing (a small window, a
// large text). A row inside the content (the offers of an empty state, a setting) and the card of a side panel may break: they are
// measured for --json only. At 800x600 with 200 % text the lines are only counted, and no button may leave its box.
import { EXTRA, FIRST } from './preview-decisions.mjs'

const SIZES = [
  ['1280x800', { width: 1280, height: 800 }, true],
  ['1000x700', { width: 1000, height: 700 }, true],
  ['800x600 at 200 %', { width: 800, height: 600, scale: 2 }, false],
]

// The interface takes the system's font, and the widest usual one is GNOME's: the same row needs a tenth more room there
// than in the font of a headless browser. Both are measured.
const FONTS = [
  ['the default font', null],
  ['Adwaita Sans', "'Adwaita Sans', Inter, system-ui, sans-serif"],
]
const FONT = (family) => `(() => {
  window.__rowFont ??= new CSSStyleSheet()
  window.__rowFont.replaceSync(${JSON.stringify(family ? `:root { --font-ui: ${family} !important }` : '')})
  if (!document.adoptedStyleSheets.includes(window.__rowFont)) document.adoptedStyleSheets.push(window.__rowFont)
})()`

const FRAME = `new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() => r(true))))`

const PAGE = `(() => {
  const boxed = (e) => { const r = e.getBoundingClientRect(); return r.width > 1.5 && r.height > 1.5 && getComputedStyle(e).visibility !== 'hidden' }
  const dialogs = [...document.querySelectorAll('dialog:modal, .tab-question, .handover-card, .hold')].filter(boxed)
  const rows = []
  for (const dialog of dialogs) for (const row of dialog.querySelectorAll('.actions')) {
    if (!boxed(row)) continue
    const buttons = [...row.querySelectorAll('button, a.btn')].filter(boxed)
    if (!buttons.length) continue
    const box = dialog.getBoundingClientRect(), s = getComputedStyle(row)
    const rects = buttons.map((b) => b.getBoundingClientRect())
    // A new line starts where a button lies wholly under the one before it.
    const lines = 1 + rects.filter((r, i) => i && r.top >= rects[i - 1].bottom - 1).length
    const time = [...row.querySelectorAll('.time-left')].find(boxed)?.getBoundingClientRect()
    rows.push({
      kind: dialog.matches('dialog:modal') ? 'dialog' : dialog.matches('.tab-question') ? 'tab question' : 'card',
      dialog: dialog.querySelector('[data-testid]')?.dataset.testid ?? '',
      lines,
      // Where the time left stands: beside the buttons, or on a line of its own.
      time: time ? (rects.some((r) => time.top < r.bottom - 1 && time.bottom > r.top + 1) ? 'beside' : 'apart') : 'none',
      timeWidth: time ? Math.round(time.width) : 0, timeHeight: time ? Math.round(time.height) : 0,
      buttonsWidth: Math.round(rects.reduce((n, r) => n + r.width, 0) + (rects.length - 1) * parseFloat(s.columnGap)),
      room: Math.round(row.clientWidth - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight)),
      box: Math.round(box.width),
      labels: buttons.map((b) => b.textContent.trim()).join(' | '),
      tall: rects.some((r) => r.height > Math.min(...rects.map((x) => x.height)) + 2),
      out: buttons.filter((b, i) => rects[i].left < box.left - 1 || rects[i].right > box.right + 1).map((b) => b.dataset.testid || b.textContent.trim()),
      part: !!row.closest('.modal-scroll, .setting, .connect-empty-actions'),
    })
  }
  return rows
})()`

export async function rows({ views, only, setup, openOrReport, evaluate, sleep, json, part }) {
  let failures = 0, seen = 0
  const all = []
  // --part 2/4: every fourth page from the second one, so that several runs share the work.
  const [mine, parts] = (part ?? '1/1').split('/').map(Number)
  for (const [i, [view, query]] of [...views, ...EXTRA].entries()) {
    if (i % parts !== mine - 1) continue
    if (only && !only.split(',').some((part) => view.includes(part))) continue
    for (const lang of ['pl', 'en']) {
      await setup(SIZES[0][1])
      if (!(await openOrReport(`${view} (${lang})`, `${query}&lang=${lang}`))) {
        failures++
        continue
      }
      if (FIRST[view]) {
        await evaluate(FIRST[view])
        await sleep(400)
      }
      // A page without a dialog has none in the other language either.
      if (!(await evaluate(PAGE)).length) break
      for (const [size, opts, one] of SIZES) for (const [font, family] of FONTS) {
        await setup(opts)
        await evaluate(FONT(family))
        await evaluate(FRAME)
        for (const r of await evaluate(PAGE)) {
          seen++
          all.push({ view, lang, size, font, ...r })
          const say = (what) => {
            failures++
            console.log(`FAIL: rows: ${view} (${lang}, ${size}, ${font}): ${what}`)
          }
          if (one && r.kind !== 'card' && !r.part && r.lines > 1) say(`the buttons take ${r.lines} lines [${r.labels}]; they need ${r.buttonsWidth} px, the time ${r.timeWidth} px, the row has ${r.room} px`)
          if (r.out.length) say(`outside the box: ${r.out.join(', ')}`)
        }
      }
    }
  }
  if (json) (await import('node:fs')).writeFileSync(json, JSON.stringify(all))
  if (!seen) {
    failures++
    console.log('FAIL: rows: no row of buttons was found')
  }
  console.log(`rows: ${seen} row(s) of buttons looked at, ${failures} failure(s)`)
  return failures
}
