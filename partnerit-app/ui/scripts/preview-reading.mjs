// The part of the preview's layout check (preview-shots.mjs) about reading: what a person sees of a question before they
// answer it, line by line. The other checks ask whether a control is inside its box; these ask whether what is shown can be
// read and whether it says that there is more. It measures the page as it is painted, not the modules that arrange it
// (src/scroll-ends.ts, src/reached.ts). It reports
//   - a question on the page (a held command, an agent's request, "Is this the same machine?", a web page's own dialog) that
//     shows no line of itself, or whose answers are not whole on the screen while nothing says that there is more;
//   - two "Show the rest" beside each other in one row, or two lines that lead to a question over each other;
//   - a line of text cut in half above docked buttons, above the sign of more, or at the edge of a box inside a question;
//   - the sign of more drawn over text (it has to cover what is under it, whole lines at a time);
//   - a short name (an agent's id, a host) that breaks at its hyphen in a question or a warning;
//   - an empty field that cuts its placeholder, a list of a web page that does not hold its note;
//   - a control cut by the docked heading of a dialog that opens at one of its parts;
//   - the keyboard on another radio button than the chosen one;
//   - the status of the login cut in an ordinary window at normal text size.
export const READ_LINT = `(() => {
  const out = []
  const name = (e) => e.dataset?.testid || e.id || (e.className && String(e.className).split(' ')[0]) || e.tagName
  const say = (s) => '"' + s.trim().replace(/\\s+/g, ' ').slice(0, 40) + '"'
  const modal = [...document.querySelectorAll('dialog[open]')].filter((d) => d.matches(':modal') && getComputedStyle(d).visibility !== 'hidden').pop()
  const scope = modal ?? document.body
  const boxed = (e) => { const r = e.getBoundingClientRect(); return r.width > 1.5 && r.height > 1.5 && getComputedStyle(e).visibility !== 'hidden' }
  const NEAR = 2.5
  // What a box shows of its content: the window, less what every box around it cuts.
  const views = new Map()
  const view = (e) => {
    if (!e) return { top: 0, bottom: innerHeight }
    if (views.has(e)) return views.get(e)
    const v = { ...view(e.parentElement) }
    if (e.getClientRects().length && /(auto|scroll|hidden|clip)/.test(getComputedStyle(e).overflowY)) {
      const r = e.getBoundingClientRect()
      Object.assign(v, { top: Math.max(v.top, r.top), bottom: Math.min(v.bottom, r.bottom) })
    }
    views.set(e, v)
    return v
  }
  const lines = []
  const walk = document.createTreeWalker(scope, NodeFilter.SHOW_TEXT)
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    const el = n.parentElement
    if (!n.nodeValue.trim() || !el.getClientRects().length || el.closest('.xterm, .visually-hidden, option, script, style, [aria-hidden=true]')) continue
    if (getComputedStyle(el).visibility === 'hidden' || el.closest('details:not([open]) > :not(summary)')) continue
    const range = document.createRange()
    range.selectNodeContents(n)
    for (const r of range.getClientRects()) if (r.width > 1 && r.height > 1) lines.push({ n, el, r, v: view(el) })
  }
  const whole = (r, v) => r.top >= v.top - NEAR && r.bottom <= v.bottom + NEAR
  // The sign of more: a pseudo-element that hangs over a docked row, or sticks to the lower edge of the box.
  const sign = (e, which) => {
    const s = getComputedStyle(e, which)
    if (s.content === 'none' || s.content === 'normal' || s.display === 'none' || !parseFloat(s.height)) return null
    const alpha = s.backgroundColor.match(/^rgba\\(.*, ([\\d.]+)\\)$/)
    return { height: parseFloat(s.height), solid: s.backgroundImage === 'none' && (!alpha || Number(alpha[1]) >= 1) && s.backgroundColor !== 'transparent' }
  }
  const across = (l, box) => l.r.right > box.left + 1 && l.r.left < box.right - 1
  const edge = (what, box, bottom, more, own) => {
    const y = bottom - (more?.height ?? 0)
    for (const l of own) {
      if (!across(l, box) || l.r.bottom <= l.v.top + NEAR || l.r.top >= Math.min(bottom, l.v.bottom) - NEAR) continue
      if (more && !more.solid && l.r.bottom > y + NEAR && l.r.top < bottom - NEAR) { out.push('the sign of more is drawn over text at ' + what + ': ' + say(l.n.nodeValue)); return }
      if (l.r.top < y - NEAR && l.r.bottom > y + NEAR) { out.push('a line is cut in half at ' + what + ': ' + say(l.n.nodeValue)); return }
    }
  }
  // A box inside with a sign of its own ends above the row: what its sign covers is not cut at the row, and its end is read below.
  const ownEnd = (e, around) => { const b = e.closest('[data-more=edge]'); return Boolean(b && b !== around && around.contains(b) && sign(b, '::after')) }
  const QUESTIONS = '.hold, .handover-card, .web-strip:has(form), .tab-question, dialog'
  for (const d of scope.querySelectorAll('.actions, .hold-decision, .link-band-actions, .web-dialog-form')) {
    if (!boxed(d) || getComputedStyle(d).position !== 'sticky') continue
    const r = d.getBoundingClientRect()
    const v = view(d.parentElement)
    if (r.top >= v.bottom - NEAR || r.bottom <= v.top) continue
    const around = d.closest('.hold, .handover-card, .web-strip, .modal-body, .prompt-question, .core-setup, .shell-bands') ?? d.parentElement
    edge('the buttons of ' + name(around), r, r.top, sign(d, '::before'), lines.filter((l) => around.contains(l.el) && !d.contains(l.el) && !ownEnd(l.el, around)))
  }
  for (const b of scope.querySelectorAll('*')) {
    if (!boxed(b) || b.closest('.xterm') || !/(auto|scroll)/.test(getComputedStyle(b).overflowY) || b.matches('.picker-list') || b.scrollHeight - b.clientHeight - b.scrollTop <= 4) continue
    const more = b.dataset.more === 'row' ? null : sign(b, '::after')
    // A box in a question, and every box that carries the sign (a list to choose from is ordinary scrolled content).
    if (!more && (b.dataset.more === 'row' || b.matches('.side-panel, .modal-body, .prompt-question, .modal, .handover-card') || !b.closest(QUESTIONS))) continue
    const r = b.getBoundingClientRect()
    const s = getComputedStyle(b)
    const bottom = r.bottom - parseFloat(s.borderBottomWidth)
    if (r.bottom > view(b.parentElement).bottom + NEAR) continue
    if (more) {
      const hit = document.elementFromPoint(r.left + r.width / 2, bottom - 4)
      if (hit && !b.contains(hit) ? false : hit !== b) out.push('the sign of more is not at the end of ' + name(b))
    }
    edge('the end of ' + name(b), r, bottom, more, lines.filter((l) => l.el !== b ? b.contains(l.el) : true))
  }
  // A control under the docked heading of a dialog is whole or out of view when the dialog opens at a part of it. (The
  // keyboard is on the heading of that part then; where it is on a control of a row, the person has scrolled there.)
  for (const h of modal?.querySelector(':popover-open') || !document.activeElement?.matches('h2, h3') ? [] : modal?.querySelectorAll('.modal-body > .modal-head') ?? []) {
    if (!boxed(h) || getComputedStyle(h).position !== 'sticky') continue
    const y = h.getBoundingClientRect().bottom
    for (const c of h.parentElement.querySelectorAll('button, input, select')) {
      const r = c.getBoundingClientRect()
      if (!h.contains(c) && boxed(c) && r.top < y - 1 && r.bottom > y + 4) out.push('a control is cut under the heading of the dialog: ' + name(c))
    }
  }
  for (const row of scope.querySelectorAll('.actions, .hold-decision')) if ([...row.querySelectorAll('[data-step=show]')].filter(boxed).length > 1) out.push('two buttons of a row show the rest: ' + name(row.querySelector('[data-step=show]')))
  // A question on the page: a line of it is read, and its answers are there or something says that there is more.
  if (!modal) {
    const asked = [...document.querySelectorAll('.hold, .handover-card, .web-strip:has(form)')].filter(boxed)
    const hit = (e) => { const r = e.getBoundingClientRect(); const at = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2); return Boolean(at && (at === e || e.contains(at))) }
    // (A line at the view's lower edge that leads to it says so.)
    const leads = [...document.querySelectorAll('[data-testid=host-question-below]')].some((e) => boxed(e) && whole(e.getBoundingClientRect(), view(e.parentElement)) && hit(e))
    if ([...document.querySelectorAll('[data-testid=host-question-below]')].filter(boxed).length > 1) out.push('several lines lead to a question at the same edge')
    let begun = 0
    for (const q of asked) {
      const answers = [...q.querySelectorAll('[data-decides], .actions button, form button')].filter(boxed)
      const own = lines.filter((l) => q.contains(l.el) && !l.el.closest('button, .actions, .hold-decision, .time-left'))
      const docks = [...q.querySelectorAll('.actions, .hold-decision, form')].filter((d) => boxed(d) && getComputedStyle(d).position === 'sticky').map((d) => d.getBoundingClientRect().top - (sign(d, '::before')?.height ?? 0))
      const read = own.filter((l) => whole(l.r, { top: l.v.top, bottom: Math.min(l.v.bottom, ...docks) }))
      const there = answers.filter((b) => whole(b.getBoundingClientRect(), view(b.parentElement)) && hit(b))
      if (!read.length && !there.length) continue
      begun++
      if (!read.length) out.push('only the answers of a question are in view: ' + name(q))
      // (The mark alone is not enough: the row or the edge that carries the sign has to be on the screen itself.)
      const says = leads || [q.closest('[data-more]'), ...q.querySelectorAll('[data-more]')].some((e) => {
        if (!e) return false
        if (e.dataset.more !== 'row') return whole({ top: e.getBoundingClientRect().bottom - 4, bottom: e.getBoundingClientRect().bottom }, view(e.parentElement))
        return [...e.querySelectorAll('.actions, .hold-decision, .link-band-actions, .web-dialog-form')].some((d) => boxed(d) && sign(d, '::before') && [...d.querySelectorAll('button')].filter(boxed).some((b) => whole(b.getBoundingClientRect(), view(b.parentElement)) && hit(b)))
      })
      if (there.length < answers.length && !says) out.push('answers of a question are out of view and nothing says so: ' + name(answers.find((b) => !there.includes(b))))
    }
    // A question above the view was scrolled past; one below it was not seen yet.
    const past = (q) => q.getBoundingClientRect().bottom <= view(q.parentElement).top + NEAR
    if (asked.some((q) => !past(q)) && !begun && !leads) out.push('a question waits out of view: ' + name(asked[0]))
  }
  // Short names stay whole. (A key or a found secret is a value, and a word of a sentence breaks as words do.)
  const VALUES = /^(core-question-key|incident-value)$/, WORDS = /^(non-interactive|Chromium-family)$/
  for (const l of new Set(lines.filter((x) => x.el.closest('.message, .hold, .handover-card, .term-warnings, .modal-body, .prompt-question, .shell-bands')).map((x) => x.n))) {
    for (const m of l.nodeValue.matchAll(/[\\p{L}\\p{N}_.@]+(?:-[\\p{L}\\p{N}_.@]+)+/gu)) {
      if (m[0].length > 28 || VALUES.test(l.parentElement.closest('[data-testid]')?.dataset.testid ?? '') || WORDS.test(m[0]) || !/[a-z]/.test(m[0]) || /[/\\\\]/.test(l.nodeValue[m.index - 1] ?? '') || /[/\\\\]/.test(l.nodeValue[m.index + m[0].length] ?? '')) continue
      const range = document.createRange()
      range.setStart(l, m.index)
      range.setEnd(l, m.index + m[0].length)
      const rects = [...range.getClientRects()].filter((r) => r.width > 1)
      if (rects.length > 1 && rects.at(-1).top - rects[0].top > 4) out.push('a name breaks at its hyphen: ' + m[0] + ' in ' + name(l.parentElement.closest('[data-testid]') ?? l.parentElement))
    }
  }
  const pen = document.createElement('canvas').getContext('2d')
  for (const f of document.querySelectorAll('input[placeholder], textarea[placeholder]')) {
    if (!boxed(f) || f.value || f.matches(':disabled')) continue
    const s = getComputedStyle(f)
    pen.font = s.fontWeight + ' ' + s.fontSize + ' ' + s.fontFamily
    const room = f.clientWidth - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight)
    const need = pen.measureText(f.placeholder).width
    if (need > room + 1 && s.textOverflow !== 'ellipsis') out.push('the placeholder of ' + name(f) + ' is cut (' + Math.round(need) + ' > ' + Math.round(room) + ' px)')
  }
  for (const l of scope.querySelectorAll('.web-select')) {
    const r = l.getBoundingClientRect(), s = getComputedStyle(l)
    for (const c of l.children) if (c.getBoundingClientRect().right > r.right - parseFloat(s.borderRightWidth) + 0.5) out.push('the list of a page does not hold ' + name(c) + ' (' + Math.round(c.getBoundingClientRect().right - r.right) + ' px)')
    const clip = l.closest('.desktop-stage')?.getBoundingClientRect(), v = view(l.parentElement)
    if (clip && (r.bottom > Math.min(clip.bottom, v.bottom) + 1 || r.top < clip.top - 1)) out.push('the list of a page goes past the page (' + Math.round(r.bottom - Math.min(clip.bottom, v.bottom)) + ' px)')
    const box = l.querySelector('.web-select-list'), b = box?.getBoundingClientRect()
    if (box && box.scrollHeight - box.clientHeight - box.scrollTop > 4 && [...box.children].some((o) => { const x = o.getBoundingClientRect(); return x.top < b.bottom - 4 && x.bottom > b.bottom + 4 })) out.push('the list of a page cuts an option in half')
  }
  const at = document.activeElement
  if (at?.matches?.('input[type=radio]:not(:checked)') && [...document.querySelectorAll('input[type=radio]:checked')].some((x) => x.name === at.name)) out.push('the keyboard is on another choice than the chosen one: ' + at.value)
  if (innerWidth >= 1280 && parseFloat(getComputedStyle(document.documentElement).fontSize) <= 16) for (const e of document.querySelectorAll('.statusbar .status-line, .statusbar:has(.status-problem) :is(.core-indicator-name, .mode-account, .status-text)')) if (boxed(e) && !e.closest('.visually-hidden') && e.scrollWidth > e.clientWidth + 1) out.push('the status is cut: ' + say(e.textContent))
  return [...new Set(out)]
})()`
