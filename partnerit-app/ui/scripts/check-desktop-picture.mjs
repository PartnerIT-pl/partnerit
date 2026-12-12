// The round trip of the window's picture decoder (src/desktop-picture.ts, work package 9.10c): the messages the core's
// encoder writes for a few lossless scenes, drawn by the page's decoder on a buffer, must give exactly the picture the
// Rust reference decoder draws. The fixtures come from the picture crate:
//
//   cargo run -p partnerit-picture --example fixtures -- /tmp/picture-fixtures.bin
//   node scripts/check-desktop-picture.mjs /tmp/picture-fixtures.bin
//
// A second pass drops a message: the decoder must ask for a key once, draw nothing meanwhile, and be exact again from
// the next key on. Node runs the TypeScript module as it is (type stripping, Node 22.18 or later).
import { readFileSync } from 'node:fs'
import { BLOCK, PictureDecoder, parseHeader } from '../src/desktop-picture.ts'

const file = process.argv[2]
if (!file) {
  console.error('usage: node scripts/check-desktop-picture.mjs <fixtures file>')
  process.exit(2)
}

/** The updates of the fixtures: their messages and the expected picture after each. */
function readFixtures(buf) {
  const v = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
  const updates = []
  let i = 0
  while (i < buf.length) {
    const n = v.getUint32(i, true)
    i += 4
    const messages = []
    for (let k = 0; k < n; k++) {
      const len = v.getUint32(i, true)
      i += 4
      // A copy: a Buffer's slice shares the memory of the whole file.
      messages.push(Uint8Array.prototype.slice.call(buf, i, i + len).buffer)
      i += len
    }
    const width = v.getUint16(i, true)
    const height = v.getUint16(i + 2, true)
    i += 4
    const pixels = buf.subarray(i, i + width * height * 4)
    i += width * height * 4
    updates.push({ messages, width, height, pixels })
  }
  return updates
}

/** A Surface on an RGBA buffer, as the canvas behaves. */
class BufferSurface {
  width = 0
  height = 0
  px = new Uint8Array(0)
  slots = new Map()

  /** A new desktop size clears the picture to opaque black, as the page's canvas does on a `size` message. */
  resize(width, height) {
    this.width = width
    this.height = height
    this.px = new Uint8Array(width * height * 4)
    for (let i = 3; i < this.px.length; i += 4) this.px[i] = 255
  }

  putPixels(x, y, w, h, rgba) {
    for (let r = 0; r < h; r++) this.px.set(rgba.subarray(r * w * 4, (r + 1) * w * 4), ((y + r) * this.width + x) * 4)
  }

  async drawJpeg() {
    throw new Error('the fixtures are lossless')
  }

  read(x, y, w, h) {
    const out = new Uint8Array(w * h * 4)
    for (let r = 0; r < h; r++) out.set(this.px.subarray(((y + r) * this.width + x) * 4, ((y + r) * this.width + x + w) * 4), r * w * 4)
    return out
  }

  copy(sx, sy, w, h, dx, dy) {
    this.putPixels(dx, dy, w, h, this.read(sx, sy, w, h))
  }

  drawBlock(slot, x, y) {
    const b = this.slots.get(slot)
    if (!b) throw new Error(`empty slot ${slot}`)
    this.putPixels(x, y, BLOCK, BLOCK, b)
  }

  storeBlocks(slot, x, y, count) {
    for (let i = 0; i < count; i++) this.slots.set(slot + i, this.read(x + i * BLOCK, y, BLOCK, BLOCK))
  }
}

async function run(updates, drop) {
  const surface = new BufferSurface()
  let asked = 0
  const decoder = new PictureDecoder(surface, () => asked++)
  const exact = []
  for (const [u, up] of updates.entries()) {
    for (const [k, m] of up.messages.entries()) {
      if (drop && drop[0] === u && drop[1] === k) continue
      const h = parseHeader(m)
      if (h.desktopWidth !== surface.width || h.desktopHeight !== surface.height) surface.resize(h.desktopWidth, h.desktopHeight)
      await decoder.apply(m)
    }
    exact.push(surface.width === up.width && surface.height === up.height && Buffer.compare(surface.px, up.pixels) === 0)
  }
  return { exact, asked, stats: decoder.stats }
}

const updates = readFixtures(readFileSync(file))
let failed = false
const check = (ok, what) => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`)
  failed ||= !ok
}

const all = await run(updates, null)
check(updates.length > 10, `${updates.length} updates read`)
check(all.exact.every(Boolean), `every update exact (${all.exact.filter((e) => !e).length} differ)`)
check(all.asked === 0 && all.stats.failed === 0, `no key asked, nothing failed (${JSON.stringify(all.stats)})`)
check(all.stats.copy > 0 && all.stats.refs > 0 && all.stats.palette > 0, 'the scenes use copies, cached blocks and palettes')

// The second update (typing) loses its first message; the next key is the new size (the sixth update).
const lost = await run(updates, [1, 0])
const firstKey = updates.findIndex((u, i) => i > 1 && u.messages.length > 0 && (new Uint8Array(u.messages[0])[1] & 2) !== 0)
check(lost.asked === 1, `a lost message asks for one key (${lost.asked})`)
check(lost.stats.skipped > 0, `the messages until the key are skipped (${lost.stats.skipped})`)
check(firstKey > 1 && lost.exact.slice(firstKey).every(Boolean), `exact again from the key at update ${firstKey + 1}`)

process.exit(failed ? 1 : 0)
