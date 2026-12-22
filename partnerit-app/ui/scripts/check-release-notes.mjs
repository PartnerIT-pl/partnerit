// Runs src/release-notes.ts (job-96h4) against notes in both formats and against hostile text: headings with their
// emoji apart, lists, strong text, code, https links only, the "Link protocol" line dropped, the folded list of commits,
// and HTML kept as literal text. Needs a Node that runs TypeScript files (22.18 or later).
import { inline, parseNotes, safeUrl } from '../src/release-notes.ts'

let failed = 0
const check = (ok, what) => {
  if (!ok) {
    failed++
    console.error(`FAIL: ${what}`)
  }
}
const text = (parts) => parts.map((p) => (p.t === 'strong' ? text(p.c) : p.v)).join('')
const kinds = (parts) => parts.map((p) => p.t).join(',')

// ---- the current format
const current = `Cloud systems arrive in the window 🎉 Packages for Linux and Windows.

**Update the cores on your jumphosts after the window.**

Link protocol: 7 (oldest accepted: 6)

## ✨ New
- **Azure systems**: add a resource group and see its \`vm\` hosts.
- **What's new?** in the status bar.

## ⚠️ Known issues
- A long line
  that continues.

## 🧪 Tested
Ran on win11. See https://github.com/PartnerIT-pl/partnerit/releases.

<details><summary>Commits since v0.2.10</summary>

- Window: a fix (abc1234)
- UI: another (def5678)
</details>`
const b = parseNotes(current)
check(b[0].type === 'paragraph' && text(b[0].text).startsWith('Cloud systems'), 'the headline is the first paragraph')
check(b[1].type === 'paragraph' && b[1].text[0].t === 'strong', 'the action is strong text')
check(!JSON.stringify(b).includes('Link protocol'), 'the Link protocol line is dropped')
const h = b.find((x) => x.type === 'heading')
check(h && h.emoji === '✨' && text(h.text) === 'New' && h.depth === 2, 'a heading keeps its emoji apart')
check(b.some((x) => x.type === 'heading' && x.emoji === '⚠️' && text(x.text) === 'Known issues'), 'an emoji with a variation selector is kept apart')
const list = b.find((x) => x.type === 'list')
check(list && list.items.length === 2 && kinds(list.items[0]) === 'strong,text,code,text', 'a list item with strong text and code')
check(b.some((x) => x.type === 'list' && text(x.items[0]) === 'A long line that continues.'), 'an indented line continues its item')
const tested = b.find((x) => x.type === 'paragraph' && text(x.text).startsWith('Ran'))
const link = tested.text.find((p) => p.t === 'link')
check(link && link.url === 'https://github.com/PartnerIT-pl/partnerit/releases' && tested.text.at(-1).v === '.', 'a bare address is a link without the full stop')
const d = b.at(-1)
check(d.type === 'details' && d.summary === 'Commits since v0.2.10' && d.blocks[0].type === 'list' && d.blocks[0].items.length === 2, 'the commits are a folded list with their summary')

// ---- the older format
const older = `Direct connections and more.

## New
- One

## Changed
* Two

## Fixed
1. Three
2. Four

**Full Changelog**: https://github.com/PartnerIT-pl/partnerit/compare/v0.2.9...v0.2.10`
const o = parseNotes(older)
check(o.filter((x) => x.type === 'heading').map((x) => text(x.text)).join('|') === 'New|Changed|Fixed', 'older headings')
check(o.filter((x) => x.type === 'heading').every((x) => x.emoji === ''), 'a heading without an emoji')
check(o.some((x) => x.type === 'list' && x.ordered && x.items.length === 2), 'a numbered list')
check(o.at(-1).text.some((p) => p.t === 'link' && p.url.endsWith('v0.2.9...v0.2.10')), 'the changelog link')

// ---- hostile text
check(safeUrl('javascript:alert(1)') === null && safeUrl('http://example.test') === null && safeUrl('file:///etc/passwd') === null && safeUrl('/relative') === null, 'only https addresses')
check(safeUrl('https://github.com/x') === 'https://github.com/x', 'an https address')
const js = inline('[click](javascript:alert(1)) and [ok](https://example.test/a)')
check(!js.some((p) => p.t === 'link' && p.url.startsWith('javascript')) && js.some((p) => p.t === 'link' && p.url === 'https://example.test/a'), 'a javascript link is text, an https link is a link')
const html = parseNotes('<img src=x onerror=alert(1)>\n\n<script>alert(1)</script>\n\n- <b>bold</b>')
check(html[0].type === 'paragraph' && text(html[0].text) === '<img src=x onerror=alert(1)>', 'HTML stays literal text')
check(text(html[2].items[0]) === '<b>bold</b>', 'HTML in a list item stays literal text')
check(parseNotes('<!-- hidden\nstill hidden -->\nShown').length === 1, 'an HTML comment is dropped')
const nested = parseNotes('<details><summary><b>Outer</b> &amp; more</summary>\n<details><summary>Inner</summary>\n- x\n</details>\n</details>')
check(nested.length >= 1 && nested[0].summary === 'Outer & more', 'a summary is plain text')
check(parseNotes('<details><summary>Open</summary>\n- never closed').length === 1, 'a folded part that never closes ends with the text')
check(code(inline('`**not strong**`')), 'nothing is read inside code')
function code(parts) {
  return parts.length === 1 && parts[0].t === 'code' && parts[0].v === '**not strong**'
}
check(parseNotes('').length === 0 && parseNotes('\n\n').length === 0, 'an empty body')

if (failed) {
  console.error(`${failed} release notes check(s) failed`)
  process.exit(1)
}
console.log('release notes: all checks passed')
