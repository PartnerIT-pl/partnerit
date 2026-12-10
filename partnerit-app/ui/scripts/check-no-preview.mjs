// Fails when the development preview (preview.html, src/preview/) or its fake data reached the production build in
// dist/. Run after `vite build` (`npm run build` does).
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'

const dist = new URL('../dist/', import.meta.url).pathname
// Markers that only the preview holds: its file marker, its fake hosts and names, its mock layer.
const MARKERS = ['PREVIEW-ONLY', 'web-01.example.test', 'db-01.example.test', 'fake-user-0001', 'fakehash0', 'conv-demo-0001', 'preview: no mock for', 'mockIPC']
const files = []
const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) walk(p)
    else files.push(p)
  }
}
walk(dist)
const found = []
for (const f of files) {
  if (/preview/i.test(f.slice(dist.length))) found.push(`${f}: a preview file`)
  const text = readFileSync(f, 'latin1')
  for (const m of MARKERS) if (text.includes(m)) found.push(`${f}: contains "${m}"`)
}
if (found.length) {
  console.error(`The production build holds the preview:\n${found.join('\n')}`)
  process.exit(1)
}
console.log(`no-preview OK: ${files.length} file(s) in dist/ hold none of ${MARKERS.length} preview markers`)
