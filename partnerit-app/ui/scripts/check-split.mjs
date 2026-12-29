// Runs the rules of two tabs shown together (src/split.ts) and of the names a person gives to tabs (src/session-title.ts)
// through what a person can do: a third tab selected, one closed, the panes swapped, a window too small, a name typed.
// Needs a Node that runs TypeScript files (22.18 or later).
import { readFileSync } from 'node:fs'
import { cleanTabName, TAB_NAME_MAX, typedTabName } from '../src/session-title.ts'
import { arrangement, clampShare, companionOf, DIVIDER, fits, inPair, MIN_HEIGHT, MIN_VIEW_WIDTH, MIN_WIDTH, partnerIn, shareAt, shareLimits, shownOf, stripOrder, swapped } from '../src/split.ts'

let failed = 0
let ran = 0
const is = (what, got, wanted) => {
  ran++
  if (JSON.stringify(got) === JSON.stringify(wanted)) return
  failed++
  console.log(`FAIL: ${what}: ${JSON.stringify(got)}, expected ${JSON.stringify(wanted)}`)
}
const pair = { first: 2, second: 5 }
const tabs = [1, 2, 3, 4, 5, 6].map((key) => ({ key }))
const order = (p, list = tabs) => stripOrder(list, p).map((t) => t.key)
const room = (width, height, rem = 16) => ({ width, height, rem })

// ---- what is on screen
is('no pair: the selected tab', shownOf(null, 3, 'columns'), [3])
is('nothing open', shownOf(null, null, 'columns'), [])
is('the first of the pair selected: both, in their order', shownOf(pair, 2, 'columns'), [2, 5])
is('the second selected: both, in the same order', shownOf(pair, 5, 'rows'), [2, 5])
is('a third tab selected: it alone', shownOf(pair, 3, 'columns'), [3])
is('no room for two: the selected one alone', shownOf(pair, 5, 'one'), [5])

// ---- one closed, the panes swapped
is('the other of the first', partnerIn(pair, 2), 5)
is('the other of the second', partnerIn(pair, 5), 2)
is('a tab outside the pair has none', partnerIn(pair, 3), null)
is('no pair, no other', partnerIn(null, 2), null)
is('membership', [inPair(pair, 2), inPair(pair, 3), inPair(pair, null), inPair(null, 2)], [true, false, false, false])
is('swapped', shownOf(swapped(pair), 2, 'columns'), [5, 2])
is('swapped twice is as before', swapped(swapped(pair)), pair)

// ---- the strip
is('no pair: as opened', order(null), [1, 2, 3, 4, 5, 6])
is('the pair stands together, where the earlier one is', order(pair), [1, 2, 5, 3, 4, 6])
is('in the order of the panes', order(swapped(pair)), [1, 5, 2, 3, 4, 6])
is('a pair with a tab that is gone changes nothing', order(pair, tabs.filter((t) => t.key !== 5)), [1, 2, 3, 4, 6])

// ---- what the shortcut puts beside the selected tab
is('the tab shown before', companionOf(4, [4, 1, 6], [1, 2, 4, 6]), 1)
is('not one that is closed', companionOf(4, [4, 9, 6], [1, 2, 4, 6]), 6)
is('nothing shown before: the next in the strip', companionOf(2, [2], [1, 2, 4]), 4)
is('the last in the strip: the one before it', companionOf(4, [4], [1, 2, 4]), 2)
is('one tab alone', companionOf(4, [4], [4]), null)

// ---- the room: the window is at least 800 x 600; its work area is lower by the bars
is('side by side fits in the smallest window', arrangement('columns', room(800, 530)), 'columns')
is('so does one above the other', arrangement('rows', room(800, 530)), 'rows')
is('too narrow for side by side: one above the other', arrangement('columns', room(500, 530)), 'rows')
is('too low for one above the other: side by side', arrangement('rows', room(1200, 200)), 'columns')
is('too small for either: one', arrangement('columns', room(500, 200)), 'one')
is('the smallest window at 200 % text: one', arrangement('columns', room(800, 420, 32)), 'one')
is('not measured yet: as chosen', arrangement('rows', null), 'rows')
const exact = (2 * MIN_WIDTH + DIVIDER) * 16
is('the limit itself fits, a pixel less does not', [fits('columns', room(exact, 530)), fits('columns', room(exact - 1, 530))], [true, false])
// A view needs more width than a terminal, on whichever side it stands; the height is the same.
const [term, view] = [MIN_WIDTH, MIN_VIEW_WIDTH]
is('a view needs 26 rem, a terminal 19', [view, term], [26, 19])
for (const [what, widths] of [['a terminal and a view', [term, view]], ['a view and a terminal', [view, term]], ['two views', [view, view]]]) {
  const least = (widths[0] + widths[1] + DIVIDER) * 16
  is(`${what}: the limit itself fits, a pixel less does not`, [fits('columns', room(least, 530), widths), fits('columns', room(least - 1, 530), widths)], [true, false])
  is(`${what}: a pixel less is one above the other`, arrangement('columns', room(least - 1, 530), widths), 'rows')
  is(`${what}: a pixel less in a low window is one`, arrangement('columns', room(least - 1, 200), widths), 'one')
  is(`${what}: at its limit the divider has one place`, [0, 0.5, 1].map((x) => Math.round(clampShare(x, 'columns', room(least, 530), widths) * 1000)), Array(3).fill(Math.round((1000 * widths[0]) / (widths[0] + widths[1]))))
  const wide = room(1512, 800)
  const px = 1512 - DIVIDER * 16
  is(`${what}: neither pane is dragged under its least width`, [Math.round(shareAt(0, 'columns', wide, widths) * px), Math.round((1 - shareAt(1512, 'columns', wide, widths)) * px)], [widths[0] * 16, widths[1] * 16])
}
is('the smallest window holds a terminal and a view, not two views', [arrangement('columns', room(800, 530), [term, view]), arrangement('columns', room(800, 530), [view, view])], ['columns', 'rows'])
is('and the least height', [fits('rows', room(800, (2 * MIN_HEIGHT + DIVIDER) * 16)), fits('rows', room(800, (2 * MIN_HEIGHT + DIVIDER) * 16 - 1))], [true, false])

// ---- the divider
const wide = room(1208, 700)
is('dragged to the middle', shareAt(604, 'columns', wide), 0.5)
is('dragged past the start: the least width stays', Math.round(shareAt(-50, 'columns', wide) * 1200), MIN_WIDTH * 16)
is('dragged past the end: so does the other pane', Math.round((1 - shareAt(5000, 'columns', wide)) * 1200), MIN_WIDTH * 16)
is('a share kept from a larger window is brought inside the limits', clampShare(0.9, 'columns', room(800, 530)) <= shareLimits('columns', room(800, 530)).max, true)
is('no room to spare: halves', shareLimits('columns', room(exact, 530)), { min: 0.5, max: 0.5 })

// ---- a view in a pane: what a narrow window changes in its layout, a narrow pane changes as well (kb.css, issues.css)
for (const [file, wanted] of [['kb.css', 1], ['issues.css', 4]]) {
  const css = readFileSync(new URL(`../src/styles/${file}`, import.meta.url), 'utf8')
  const blocks = [...css.matchAll(/^@(media|container pane) \(max-width: (\d+)(em|rem)\) (\{[\s\S]*?^\})/gm)].filter((m) => !m[4].includes('.term-bar-'))
  const media = blocks.filter((m) => m[1] === 'media').map((m) => m[2] + m[4])
  const panes = blocks.filter((m) => m[1] !== 'media').map((m) => m[2] + m[4])
  is(`${file}: the rules of the window and of the pane are the same`, panes, media)
  is(`${file}: and all are there`, panes.length, wanted)
}

// ---- names
is('kept as typed', cleanTabName('Produkcja: baza (główna)'), 'Produkcja: baza (główna)')
is('empty: the automatic name', [cleanTabName(''), cleanTabName('  \t ')], ['', ''])
is('one line', cleanTabName('  web\n\r 01\t x '), 'web 01 x')
is('no control characters', cleanTabName('a\u0007b\u001b[31mc'), 'a b [31mc')
is('nothing that turns the text round or hides in it', cleanTabName('\u202Egpj.exe\u200B\u2066x\u2069\uFEFF'), 'gpj.exex')
is('no half of a surrogate pair', cleanTabName('a\uD83Db'), 'ab')
is('a mark at the start stays, unlike a program\'s', cleanTabName('* prod'), '* prod')
is('an emoji counts as one and is not cut in two', [...cleanTabName('\u{1F600}'.repeat(100))].length, TAB_NAME_MAX)
is('the limit itself is not cut', cleanTabName('x'.repeat(TAB_NAME_MAX)), 'x'.repeat(TAB_NAME_MAX))
is('longer ends in an ellipsis', cleanTabName('x'.repeat(200)).endsWith('x…'), true)

is('an automatic name left as it was stays automatic', typedTabName('Terminal', 'Terminal', 'Terminal'), null)
is('a name left as it was stays', typedTabName('Production', 'Production', 'Terminal'), null)
is('emptied: the automatic name again', typedTabName(' ', 'Production', 'Terminal'), '')
is('the automatic name typed is no name of the person\'s', typedTabName('Terminal', 'Production', 'Terminal'), '')
is('changed: the new name', typedTabName('Production 2', 'Production', 'Terminal'), 'Production 2')

// ---- a name stays in the window: no module that has it calls the core
for (const file of ['tab-name.ts', 'components/TabNameField.vue', 'components/PaneHead.vue']) {
  const source = readFileSync(new URL(`../src/${file}`, import.meta.url), 'utf8')
  is(`${file} calls no command`, /\binvoke\b|\bapi\./.test(source), false)
}

console.log(failed ? `${failed} of ${ran} failed` : `two tabs together and tab names OK: ${ran} cases`)
process.exit(failed ? 1 : 0)
