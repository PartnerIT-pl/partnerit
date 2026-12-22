// The pictures of a desktop view (work package 9.10c): the core keeps the view's previous picture and sends only what
// changed, reusing pixels this page already has. The messages are written in partnerit-app/crates/picture/src/lib.rs
// and PROTOCOL.md 5.4; the Rust reference decoder is crates/picture/src/decode.rs, and this file does the same on a
// Surface: the view's canvas (CanvasSurface), or a buffer in the round-trip check (scripts/check-desktop-picture.mjs).
//
// No imports and only erasable TypeScript, so Node runs this file as it is in that check.

/** Bytes of the header of a message. */
export const HEADER = 16
export const FORMAT_JPEG = 1
export const FORMAT_PALETTE = 2
export const FORMAT_COPY = 3
export const FORMAT_REF = 4
export const FORMAT_STORE = 5
export const FLAG_LAST = 1
export const FLAG_KEY = 2
/** The side of a cached block, and the slots of the cache (32 MB of RGBA at most). */
export const BLOCK = 32
export const SLOTS = 8192

export interface PictureHeader {
  format: number
  flags: number
  x: number
  y: number
  width: number
  height: number
  desktopWidth: number
  desktopHeight: number
  /** The view's message number, wrapping at 65536. */
  seq: number
}

export function parseHeader(buf: ArrayBuffer): PictureHeader | null {
  if (buf.byteLength < HEADER) return null
  const v = new DataView(buf)
  const u = (i: number) => v.getUint16(i, true)
  return { format: v.getUint8(0), flags: v.getUint8(1), x: u(2), y: u(4), width: u(6), height: u(8), desktopWidth: u(10), desktopHeight: u(12), seq: u(14) }
}

/** What the decoder draws on. Every method may throw (or reject) when it cannot: the decoder then asks for a key. */
export interface Surface {
  /** RGBA pixels, alpha 255. */
  putPixels(x: number, y: number, width: number, height: number, rgba: Uint8ClampedArray): void
  drawJpeg(x: number, y: number, width: number, height: number, jpeg: Uint8Array): Promise<void>
  /** Copies a rectangle of the picture to another place, as through a separate copy (they may overlap). */
  copy(sx: number, sy: number, width: number, height: number, dx: number, dy: number): void
  /** Draws the block held in a slot. */
  drawBlock(slot: number, x: number, y: number): void
  /** Keeps `count` blocks of the picture, from (x, y) to the right, in the slots from `slot` on. */
  storeBlocks(slot: number, x: number, y: number, count: number): void
}

/** zlib (RFC 1950) to bytes, with the WebView's own inflater. */
export async function inflate(bytes: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([bytes as BlobPart]).stream().pipeThrough(new DecompressionStream('deflate'))
  return new Uint8Array(await new Response(stream).arrayBuffer())
}

/** Counters the self-tests read. */
export interface PictureStats {
  jpeg: number
  palette: number
  copy: number
  /** Blocks drawn from the cache. */
  refs: number
  /** Messages skipped while waiting for a key, and messages that could not be drawn. */
  skipped: number
  failed: number
  /** Key pictures asked for. */
  keysAsked: number
  /** Key pictures received (their first message). */
  keys: number
}

/**
 * Applies a view's binary messages in order. A message number that does not follow the last one, on a message that is
 * not a key, means messages were lost (or one could not be drawn): the decoder asks for a key once and draws nothing
 * until it comes, since copies and references would build on a wrong picture.
 */
export class PictureDecoder {
  readonly stats: PictureStats = { jpeg: 0, palette: 0, copy: 0, refs: 0, skipped: 0, failed: 0, keysAsked: 0, keys: 0 }
  private readonly surface: Surface
  private readonly askKey: () => void
  private next: number | null = null
  private waiting = false

  constructor(surface: Surface, askKey: () => void) {
    this.surface = surface
    this.askKey = askKey
  }

  /** Whether the decoder waits for a key picture. */
  get waitingForKey(): boolean {
    return this.waiting
  }

  /** Draws one message; false when it was skipped or could not be drawn. Never throws. */
  async apply(buf: ArrayBuffer): Promise<boolean> {
    const h = parseHeader(buf)
    if (!h) {
      this.stats.failed++
      this.lose()
      return false
    }
    const key = (h.flags & FLAG_KEY) !== 0
    if (this.next !== null && h.seq !== this.next && !key) this.lose()
    this.next = (h.seq + 1) & 0xffff
    if (key) {
      this.waiting = false
      this.stats.keys++
    }
    if (this.waiting) {
      this.stats.skipped++
      return false
    }
    try {
      await this.draw(h, new Uint8Array(buf, HEADER))
      return true
    } catch {
      this.stats.failed++
      this.lose()
      return false
    }
  }

  private lose(): void {
    if (this.waiting) return
    this.waiting = true
    this.stats.keysAsked++
    this.askKey()
  }

  private async draw(h: PictureHeader, p: Uint8Array): Promise<void> {
    const s = this.surface
    const v = new DataView(p.buffer, p.byteOffset, p.byteLength)
    const u = (i: number) => v.getUint16(i, true)
    const inside = (x: number, y: number, w: number, ht: number) => x + w <= h.desktopWidth && y + ht <= h.desktopHeight
    switch (h.format) {
      case FORMAT_JPEG:
        await s.drawJpeg(h.x, h.y, h.width, h.height, p)
        this.stats.jpeg++
        return
      case FORMAT_PALETTE: {
        if (!inside(h.x, h.y, h.width, h.height)) throw new Error('outside')
        const n = p[0] + 1
        const lut = new Uint32Array(n)
        for (let i = 0; i < n; i++) {
          // RGBA in memory on the little-endian machines every WebView runs on.
          lut[i] = (p[1 + i * 3] | (p[2 + i * 3] << 8) | (p[3 + i * 3] << 16) | (0xff << 24)) >>> 0
        }
        const idx = await inflate(p.subarray(1 + n * 3))
        const count = h.width * h.height
        if (idx.length !== count) throw new Error('short')
        const out = new Uint32Array(count)
        for (let i = 0; i < count; i++) {
          const c = idx[i]
          if (c >= n) throw new Error('index')
          out[i] = lut[c]
        }
        s.putPixels(h.x, h.y, h.width, h.height, new Uint8ClampedArray(out.buffer))
        this.stats.palette++
        return
      }
      case FORMAT_COPY: {
        const sx = u(0)
        const sy = u(2)
        if (!inside(h.x, h.y, h.width, h.height) || !inside(sx, sy, h.width, h.height)) throw new Error('outside')
        s.copy(sx, sy, h.width, h.height, h.x, h.y)
        this.stats.copy++
        return
      }
      case FORMAT_REF:
        for (let i = 0; i + 6 <= p.length; i += 6) {
          const x = u(i + 2)
          const y = u(i + 4)
          if (!inside(x, y, BLOCK, BLOCK)) throw new Error('outside')
          s.drawBlock(u(i), x, y)
          this.stats.refs++
        }
        return
      case FORMAT_STORE:
        for (let i = 0; i + 8 <= p.length; i += 8) {
          const slot = u(i)
          const x = u(i + 2)
          const y = u(i + 4)
          const count = u(i + 6)
          if (slot + count > SLOTS || !inside(x, y, count * BLOCK, BLOCK)) throw new Error('outside')
          s.storeBlocks(slot, x, y, count)
        }
        return
      default:
        throw new Error(`format ${h.format}`)
    }
  }
}

/** Slots of one page of the block cache: 32 x 32 blocks, a canvas of 1024 x 1024 pixels (4 MB), made when used. */
const PAGE_SLOTS = 1024
const PAGE_ROW = 32

type AnyCanvas = HTMLCanvasElement | OffscreenCanvas
type AnyContext = CanvasRenderingContext2D | OffscreenCanvasRenderingContext2D

function makeCanvas(width: number, height: number): { canvas: AnyCanvas; ctx: AnyContext } {
  const canvas: AnyCanvas = typeof OffscreenCanvas === 'function' ? new OffscreenCanvas(width, height) : Object.assign(document.createElement('canvas'), { width, height })
  const ctx = canvas.getContext('2d') as AnyContext | null
  if (!ctx) throw new Error('no 2d context')
  ctx.imageSmoothingEnabled = false
  return { canvas, ctx }
}

/** Draws a JPEG with `createImageBitmap` where it exists, else through an image element. */
async function decodeJpeg(bytes: Uint8Array): Promise<CanvasImageSource & { close?: () => void }> {
  const blob = new Blob([bytes as BlobPart], { type: 'image/jpeg' })
  if (typeof createImageBitmap === 'function') return createImageBitmap(blob)
  const url = URL.createObjectURL(blob)
  try {
    const img = new Image()
    img.src = url
    await img.decode()
    return img
  } finally {
    URL.revokeObjectURL(url)
  }
}

/** The view's canvas, with the block cache in pages of offscreen canvases. */
export class CanvasSurface implements Surface {
  private readonly ctx: CanvasRenderingContext2D
  private pages: ({ canvas: AnyCanvas; ctx: AnyContext } | undefined)[] = []
  private scratch: { canvas: AnyCanvas; ctx: AnyContext } | null = null

  constructor(ctx: CanvasRenderingContext2D) {
    this.ctx = ctx
  }

  /**
   * Writes one pixel of the canvas back unchanged. WebKitGTK (2.54, seen in a nested Xvnc and in a headless sway with the
   * GPU) shows a canvas whose element was `display: none` without its picture when nothing was drawn into it between
   * hiding and showing, although the canvas still holds the picture; any drawing brings the whole picture back on the
   * screen (job-7328). Called whenever the view is shown.
   */
  touch(): void {
    if (this.ctx.canvas.width && this.ctx.canvas.height) this.ctx.putImageData(this.ctx.getImageData(0, 0, 1, 1), 0, 0)
  }

  /**
   * Whether nine sampled pixels of the canvas are of one colour: a lost picture, or a plain page or desktop (a
   * diagnostic). Reads only those pixels, never keeps them.
   */
  looksUniform(): boolean {
    const { width, height } = this.ctx.canvas
    if (!width || !height) return true
    const seen = new Set<number>()
    for (const fy of [0.2, 0.5, 0.8]) {
      for (const fx of [0.2, 0.5, 0.8]) {
        const p = this.ctx.getImageData(Math.floor(width * fx), Math.floor(height * fy), 1, 1).data
        seen.add((p[0] << 16) | (p[1] << 8) | p[2])
      }
    }
    return seen.size === 1
  }

  putPixels(x: number, y: number, width: number, height: number, rgba: Uint8ClampedArray): void {
    this.ctx.putImageData(new ImageData(rgba as Uint8ClampedArray<ArrayBuffer>, width, height), x, y)
  }

  async drawJpeg(x: number, y: number, width: number, height: number, jpeg: Uint8Array): Promise<void> {
    const image = await decodeJpeg(jpeg)
    this.ctx.drawImage(image, x, y, width, height)
    image.close?.()
  }

  copy(sx: number, sy: number, width: number, height: number, dx: number, dy: number): void {
    // Through a scratch canvas: drawing a canvas onto itself with overlapping rectangles is not the same in every
    // engine.
    if (!this.scratch || this.scratch.canvas.width < width || this.scratch.canvas.height < height) {
      const w = Math.max(width, this.scratch?.canvas.width ?? 0)
      const h = Math.max(height, this.scratch?.canvas.height ?? 0)
      this.scratch = makeCanvas(w, h)
    }
    const sc = this.scratch
    sc.ctx.drawImage(this.ctx.canvas, sx, sy, width, height, 0, 0, width, height)
    this.ctx.drawImage(sc.canvas, 0, 0, width, height, dx, dy, width, height)
  }

  drawBlock(slot: number, x: number, y: number): void {
    const page = this.pages[Math.floor(slot / PAGE_SLOTS)]
    if (!page) throw new Error('empty slot')
    const i = slot % PAGE_SLOTS
    this.ctx.drawImage(page.canvas, (i % PAGE_ROW) * BLOCK, Math.floor(i / PAGE_ROW) * BLOCK, BLOCK, BLOCK, x, y, BLOCK, BLOCK)
  }

  storeBlocks(slot: number, x: number, y: number, count: number): void {
    // One copy per run of slots in one row of a page.
    while (count > 0) {
      const p = Math.floor(slot / PAGE_SLOTS)
      const page = (this.pages[p] ??= makeCanvas(PAGE_ROW * BLOCK, (PAGE_SLOTS / PAGE_ROW) * BLOCK))
      const i = slot % PAGE_SLOTS
      const n = Math.min(count, PAGE_ROW - (i % PAGE_ROW))
      page.ctx.drawImage(this.ctx.canvas, x, y, n * BLOCK, BLOCK, (i % PAGE_ROW) * BLOCK, Math.floor(i / PAGE_ROW) * BLOCK, n * BLOCK, BLOCK)
      slot += n
      x += n * BLOCK
      count -= n
    }
  }

  /** Gives the cache's memory back. */
  dispose(): void {
    for (const p of this.pages) {
      if (p) p.canvas.width = p.canvas.height = 0
    }
    this.pages = []
    if (this.scratch) this.scratch.canvas.width = this.scratch.canvas.height = 0
    this.scratch = null
  }
}
