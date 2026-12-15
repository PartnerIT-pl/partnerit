// Fails when a mark of an agent CLI (src/assets/cli-icons/*.svg) could do more than draw. The marks are inserted into
// the page as markup (src/cli-marks.ts), so a file may hold only shapes and fill colours: no script, no event
// attribute, no link or reference to another resource, no style sheet, no foreign content. Run by `npm run build`.
import { readdirSync, readFileSync } from 'node:fs'

const dir = new URL('../src/assets/cli-icons/', import.meta.url)
const ALLOWED_ELEMENTS = new Set(['svg', 'g', 'path', 'rect', 'circle', 'ellipse', 'polygon', 'polyline', 'line'])
const ALLOWED_ATTRIBUTES = new Set(['xmlns', 'xml:space', 'width', 'height', 'viewBox', 'fill', 'fill-rule', 'clip-rule', 'd', 'transform', 'x', 'y', 'rx', 'ry', 'cx', 'cy', 'r', 'points', 'x1', 'y1', 'x2', 'y2', 'opacity', 'fill-opacity'])
const failures = []
const files = readdirSync(dir).filter((f) => f.endsWith('.svg'))
for (const file of files) {
  const text = readFileSync(new URL(file, dir), 'utf8').replace(/^<\?xml[^>]*\?>\s*/, '')
  if (/<!|<\?/.test(text)) failures.push(`${file}: a declaration, comment or processing instruction`)
  for (const m of text.matchAll(/<\/?\s*([a-zA-Z][\w:-]*)([^>]*)>/g)) {
    if (!ALLOWED_ELEMENTS.has(m[1])) failures.push(`${file}: element <${m[1]}>`)
    for (const a of m[2].matchAll(/([a-zA-Z_:][\w:.-]*)\s*=\s*("[^"]*"|'[^']*')/g)) {
      if (!ALLOWED_ATTRIBUTES.has(a[1])) failures.push(`${file}: attribute ${a[1]}`)
      else if (/url\(|javascript:|data:|&/i.test(a[2])) failures.push(`${file}: a reference in ${a[1]}=${a[2]}`)
      else if (a[1] === 'xmlns' && a[2].slice(1, -1) !== 'http://www.w3.org/2000/svg') failures.push(`${file}: xmlns ${a[2]}`)
    }
  }
}
if (!files.length) failures.push('no marks found')
if (failures.length) {
  console.error(`The marks of the agent CLIs may only draw (src/assets/cli-icons):\n${failures.join('\n')}`)
  process.exit(1)
}
console.log(`cli-marks OK: ${files.length} mark(s) hold only shapes and fill colours`)
