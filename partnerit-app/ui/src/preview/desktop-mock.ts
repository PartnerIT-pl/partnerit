// PREVIEW-ONLY: a fake RDP or VNC desktop stream for the development preview, in the format of src-tauri/src/rdp_view.rs
// (shared with the VNC view through desktop_view.rs): a
// `size` message, a key picture of the desktop in JPEG tiles and two small JPEG changes (16-byte header, little-endian,
// numbered messages; desktop-picture.ts draws them), a `pointer` message, and on request `closed`. It keeps the real
// window of three unacknowledged messages, so the page's acknowledgements are exercised. (The real stream sends text
// as palettes, copies and cached blocks; the preview has no encoder for them, and JPEG exercises the same drawing.) The picture is drawn here: for RDP a plain desktop with a fake server tool and a fake
// PowerShell window, for VNC a bare X desktop with one terminal (as the test image of tests/vnc); names are under
// example.test and nothing is real.
import type { RdpInput } from '../api'
import { FLAG_KEY, FLAG_LAST, FORMAT_JPEG } from '../desktop-picture'

const HEADER = 16
const WINDOW = 3

type Sink = (m: ArrayBuffer | { type: string; [k: string]: unknown }) => void
/** What the fake desktop shows; `uac-…`: the secure desktop of a UAC prompt (a core's installation, job-1q6w). */
export type Look = 'windows' | 'x11' | 'web' | 'uac-consent' | 'uac-credentials'

interface Stream {
  view: number
  name: string
  sink: Sink
  queue: ArrayBuffer[]
  inFlight: number
  /** The next message's number. */
  seq: number
  width: number
  height: number
  host: string
  look: Look
}

const streams = new Map<number, Stream>()
let nextView = 1
/** What the user sent, as counts by kind (never the keys themselves): the keyboard checks read it. */
export const inputSeen: Record<string, number> = {}

/** Draws the fake X desktop of a VNC session: a grey root window and one terminal. */
function paintX(c: HTMLCanvasElement, host: string): HTMLCanvasElement {
  const g = c.getContext('2d')!
  const { width, height } = c
  g.fillStyle = '#4a5560'
  g.fillRect(0, 0, width, height)
  const wx = 24, wy = 24, ww = Math.min(width - 48, 720), wh = Math.min(height - 48, 460)
  g.fillStyle = '#d6d6d6'
  g.fillRect(wx, wy, ww, 24)
  g.fillStyle = '#1b1d21'
  g.font = '13px sans-serif'
  g.fillText(`demo-admin@${host}: ~`, wx + 10, wy + 16)
  g.fillStyle = '#101214'
  g.fillRect(wx, wy + 24, ww, wh - 24)
  g.fillStyle = '#d8d8d8'
  g.font = '13px monospace'
  const lines = [
    'demo-admin@build-01:~$ systemctl status demo-build-agent',
    '● demo-build-agent.service - Demo build agent',
    '     Loaded: loaded (/etc/systemd/system/demo-build-agent.service)',
    '     Active: active (running) since Thu 2026-12-10 09:12:44 CET',
    '   Main PID: 2418 (demo-agent)',
    '',
    'demo-admin@build-01:~$ _',
  ]
  lines.forEach((l, i) => g.fillText(l, wx + 10, wy + 48 + i * 18))
  return c
}

/** Where the fake web page draws its "Role" drop-down, for a page of `width` (picture pixels). */
export function webSelectBounds(width: number): { x: number; y: number; width: number; height: number } {
  const nav = width >= 720 ? 180 : 0
  return { x: nav + 24, y: 128, width: 200, height: 32 }
}

/** Draws the fake web page of a web session: a plain admin console with a filter and a table of users. */
function paintWeb(c: HTMLCanvasElement, host: string): HTMLCanvasElement {
  const g = c.getContext('2d')!
  const { width, height } = c
  g.fillStyle = '#ffffff'
  g.fillRect(0, 0, width, height)
  g.fillStyle = '#1f3347'
  g.fillRect(0, 0, width, 48)
  g.fillStyle = '#ffffff'
  g.font = '600 15px sans-serif'
  g.fillText('Demo admin console', 20, 30)
  g.font = '13px sans-serif'
  g.fillText(`demo-admin · ${host}`, Math.max(220, width - 220), 30)
  const nav = width >= 720 ? 180 : 0
  if (nav) {
    g.fillStyle = '#f2f4f6'
    g.fillRect(0, 48, nav, height - 48)
    g.fillStyle = '#1b1d21'
    for (const [i, item] of ['Dashboard', 'Users', 'Roles', 'Audit log', 'Settings'].entries()) {
      if (i === 1) {
        g.fillStyle = '#dde5ee'
        g.fillRect(0, 70 + i * 32, nav, 30)
        g.fillStyle = '#1b1d21'
      }
      g.fillText(item, 20, 90 + i * 32)
    }
  }
  const x = nav + 24
  g.fillStyle = '#1b1d21'
  g.font = '600 22px sans-serif'
  g.fillText('Users', x, 92)
  g.font = '13px sans-serif'
  g.fillText('Role', x, 120)
  const b = webSelectBounds(width)
  g.strokeStyle = '#8a939c'
  g.strokeRect(b.x + 0.5, b.y + 0.5, b.width - 1, b.height - 1)
  g.fillText('Operator', b.x + 10, b.y + 21)
  g.fillText('▾', b.x + b.width - 20, b.y + 21)
  g.fillStyle = '#2f6fb3'
  g.fillRect(b.x + b.width + 16, b.y, 90, b.height)
  g.fillStyle = '#ffffff'
  g.fillText('Filter', b.x + b.width + 42, b.y + 21)
  const rows = [
    ['demo-user-0003', 'Operator', '2026-12-09'],
    ['demo-user-0007', 'Operator', '2026-11-02'],
    ['demo-user-0012', 'Operator', '2026-08-17'],
    ['demo-user-0019', 'Operator', '2026-12-10'],
  ]
  const ty = 196
  g.fillStyle = '#f2f4f6'
  g.fillRect(x, ty, Math.min(640, width - x - 24), 32)
  g.fillStyle = '#1b1d21'
  g.font = '600 13px sans-serif'
  ;['Account', 'Role', 'Last sign-in'].forEach((h, i) => g.fillText(h, x + 12 + i * 200, ty + 21))
  g.font = '13px sans-serif'
  rows.forEach((r, j) => {
    r.forEach((v, i) => g.fillText(v, x + 12 + i * 200, ty + 56 + j * 34))
    g.strokeStyle = '#e3e6ea'
    g.beginPath()
    g.moveTo(x, ty + 66 + j * 34 + 0.5)
    g.lineTo(x + Math.min(640, width - x - 24), ty + 66 + j * 34 + 0.5)
    g.stroke()
  })
  return c
}

/** Draws Windows' UAC prompt over the dimmed desktop, about 456 by 565 pixels in its middle, as Windows does: Yes and
 *  No for an administrator (No has the focus), an administrator's name and password for a standard account. */
function paintUac(c: HTMLCanvasElement, credentials: boolean): HTMLCanvasElement {
  const g = c.getContext('2d')!
  const { width, height } = c
  g.fillStyle = 'rgba(0, 0, 0, 0.55)'
  g.fillRect(0, 0, width, height)
  const w = Math.min(456, width - 16), h = Math.min(565, height - 16)
  const x = Math.round((width - w) / 2), y = Math.round((height - h) / 2)
  g.fillStyle = '#f3f3f3'
  g.fillRect(x, y, w, h)
  g.strokeStyle = '#6b6b6b'
  g.strokeRect(x + 0.5, y + 0.5, w - 1, h - 1)
  g.fillStyle = '#1b1d21'
  g.font = '13px sans-serif'
  g.fillText('User Account Control', x + 24, y + 30)
  g.font = '600 20px sans-serif'
  ;['Do you want to allow this app to', 'make changes to your device?'].forEach((l, i) => g.fillText(l, x + 24, y + 72 + i * 28))
  g.fillStyle = '#2f6fb3'
  g.fillRect(x + 24, y + 140, 32, 32)
  g.fillStyle = '#1b1d21'
  g.font = '600 15px sans-serif'
  g.fillText('Windows PowerShell', x + 68, y + 162)
  g.font = '13px sans-serif'
  g.fillText('Verified publisher: Microsoft Windows', x + 24, y + 200)
  g.fillStyle = '#1d5fa6'
  g.fillText('Show more details', x + 24, y + 228)
  g.fillStyle = '#1b1d21'
  let by = y + h - 64
  if (credentials) {
    g.fillText('To continue, enter an admin user name and password.', x + 24, y + 270)
    for (const [i, label] of ['User name', 'Password'].entries()) {
      const fy = y + 290 + i * 48
      g.fillStyle = '#ffffff'
      g.fillRect(x + 24, fy, w - 48, 34)
      g.strokeStyle = i === 1 ? '#1d5fa6' : '#8a8a8a'
      g.lineWidth = i === 1 ? 2 : 1
      g.strokeRect(x + 24.5, fy + 0.5, w - 49, 33)
      g.lineWidth = 1
      g.fillStyle = '#6b6b6b'
      g.fillText(label, x + 34, fy + 22)
    }
    g.fillStyle = '#1b1d21'
    g.fillText('More choices', x + 24, y + 410)
  }
  by = Math.max(by, y + 440)
  const bw = Math.round((w - 60) / 2)
  for (const [i, label] of ['Yes', 'No'].entries()) {
    const bx = x + 24 + i * (bw + 12)
    g.fillStyle = i === 0 ? '#1d5fa6' : '#e1e1e1'
    g.fillRect(bx, by, bw, 36)
    g.fillStyle = i === 0 ? '#ffffff' : '#1b1d21'
    g.font = '14px sans-serif'
    g.fillText(label, bx + bw / 2 - g.measureText(label).width / 2, by + 23)
    // No has the keyboard's focus in the consent prompt.
    if (i === 1 && !credentials) {
      g.strokeStyle = '#1b1d21'
      g.lineWidth = 2
      g.strokeRect(bx - 3, by - 3, bw + 6, 42)
      g.lineWidth = 1
    }
  }
  return c
}

/** Draws the fake desktop of a session. */
function paint(width: number, height: number, host: string, look: Look = 'windows'): HTMLCanvasElement {
  const c = document.createElement('canvas')
  c.width = width
  c.height = height
  if (look === 'x11') return paintX(c, host)
  if (look === 'web') return paintWeb(c, host)
  if (look === 'uac-consent' || look === 'uac-credentials') {
    const under = paint(width, height, host, 'windows')
    c.getContext('2d')!.drawImage(under, 0, 0)
    return paintUac(c, look === 'uac-credentials')
  }
  const g = c.getContext('2d')!
  g.fillStyle = '#245a8c'
  g.fillRect(0, 0, width, height)
  // The taskbar.
  g.fillStyle = '#1b1d21'
  g.fillRect(0, height - 40, width, 40)
  g.fillStyle = '#e6e6e6'
  g.font = '14px sans-serif'
  g.fillText('⊞', 16, height - 15)
  g.fillText(new Date(2026, 11, 10, 14, 32).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }), width - 64, height - 15)
  // A server tool.
  const wx = Math.round(width * 0.06), wy = Math.round(height * 0.07), ww = Math.round(width * 0.6), wh = Math.round(height * 0.62)
  g.fillStyle = '#ffffff'
  g.fillRect(wx, wy, ww, wh)
  g.fillStyle = '#f0f0f0'
  g.fillRect(wx, wy, ww, 30)
  g.fillStyle = '#1b1d21'
  g.font = '13px sans-serif'
  g.fillText(`Server Manager - ${host}`, wx + 12, wy + 20)
  g.fillStyle = '#2b2f36'
  g.fillRect(wx, wy + 30, 150, wh - 30)
  g.fillStyle = '#ffffff'
  for (const [i, item] of ['Dashboard', 'Local Server', 'All Servers', 'IIS', 'File Services'].entries()) g.fillText(item, wx + 14, wy + 60 + i * 26)
  g.fillStyle = '#1b1d21'
  g.font = '18px sans-serif'
  g.fillText('WELCOME TO SERVER MANAGER', wx + 176, wy + 70)
  g.font = '13px sans-serif'
  for (const [i, line] of ['1  Configure this local server', '2  Add roles and features', '3  Add other servers to manage', '4  Create a server group'].entries())
    g.fillText(line, wx + 186, wy + 110 + i * 28)
  // A PowerShell window.
  const px = Math.round(width * 0.38), py = Math.round(height * 0.42), pw = Math.round(width * 0.56), ph = Math.round(height * 0.44)
  g.fillStyle = '#012456'
  g.fillRect(px, py, pw, ph)
  g.fillStyle = '#e6e6e6'
  g.fillRect(px, py, pw, 28)
  g.fillStyle = '#1b1d21'
  g.fillText('Administrator: Windows PowerShell', px + 10, py + 19)
  g.fillStyle = '#eeedf0'
  g.font = '13px monospace'
  const lines = [
    'PS C:\\Users\\demo-admin> Get-Service W3SVC, WAS',
    '',
    'Status   Name     DisplayName',
    '------   ----     -----------',
    'Running  W3SVC    World Wide Web Publishing Service',
    'Running  WAS      Windows Process Activation Service',
    '',
    'PS C:\\Users\\demo-admin> _',
  ]
  lines.forEach((l, i) => g.fillText(l, px + 10, py + 50 + i * 18))
  return c
}

function header(s: Stream, format: number, flags: number, x: number, y: number, w: number, h: number, dw: number, dh: number): Uint8Array {
  const b = new Uint8Array(HEADER)
  const v = new DataView(b.buffer)
  v.setUint8(0, format)
  v.setUint8(1, flags)
  ;[x, y, w, h, dw, dh, s.seq].forEach((n, i) => v.setUint16(2 + i * 2, n, true))
  s.seq = (s.seq + 1) & 0xffff
  return b
}

/** One tile as a JPEG message; `key` marks the messages of a key picture. */
async function jpegTile(s: Stream, src: HTMLCanvasElement, x: number, y: number, w: number, h: number, last: boolean, key: boolean): Promise<ArrayBuffer> {
  const tile = document.createElement('canvas')
  tile.width = w
  tile.height = h
  tile.getContext('2d')!.drawImage(src, x, y, w, h, 0, 0, w, h)
  const blob = await new Promise<Blob>((r) => tile.toBlob((b) => r(b!), 'image/jpeg', 0.8))
  const body = new Uint8Array(await blob.arrayBuffer())
  const out = new Uint8Array(HEADER + body.length)
  out.set(header(s, FORMAT_JPEG, (last ? FLAG_LAST : 0) | (key ? FLAG_KEY : 0), x, y, w, h, src.width, src.height))
  out.set(body, HEADER)
  return out.buffer
}

function pump(s: Stream): void {
  while (s.inFlight < WINDOW && s.queue.length) {
    s.inFlight++
    s.sink(s.queue.shift()!)
  }
}

/** `rdp_view_open` and `vnc_view_open`: starts a stream of the session's desktop to `sink`. */
export function openView(name: string, size: { width: number; height: number }, host: string, sink: Sink, look: Look = 'windows'): number {
  const view = nextView++
  const s: Stream = { view, name, sink, queue: [], inFlight: 0, seq: 0, width: size.width, height: size.height, host, look }
  streams.set(view, s)
  // A web page comes as one key picture, and the browser draws no pointer.
  if (look === 'web') {
    void webFrame(s)
    return view
  }
  void (async () => {
    const picture = paint(size.width, size.height, host, look)
    sink({ type: 'size', width: size.width, height: size.height })
    // The whole desktop first, a key in four tiles, then an update of two small changes, as the real stream does.
    const hw = Math.ceil(size.width / 2), hh = Math.ceil(size.height / 2)
    const tiles: [number, number, number, number][] = [
      [0, 0, hw, hh],
      [hw, 0, size.width - hw, hh],
      [0, hh, hw, size.height - hh],
      [hw, hh, size.width - hw, size.height - hh],
    ]
    for (const [i, [x, y, w, h]] of tiles.entries()) s.queue.push(await jpegTile(s, picture, x, y, w, h, i === tiles.length - 1, true))
    s.queue.push(await jpegTile(s, picture, 16, size.height - 32, 24, 24, false, false), await jpegTile(s, picture, size.width - 80, size.height - 32, 72, 24, true, false))
    pump(s)
    sink({ type: 'pointer', x: Math.round(size.width * 0.5), y: Math.round(size.height * 0.36), visible: true })
  })()
  return view
}

/** One whole frame of a web page, at the stream's size. */
async function webFrame(s: Stream): Promise<void> {
  const picture = paint(s.width, s.height, s.host, 'web')
  s.sink({ type: 'size', width: s.width, height: s.height })
  s.queue.push(await jpegTile(s, picture, 0, 0, s.width, s.height, true, true))
  pump(s)
}

/** `web_view_resize`: the browser's viewport follows the panel, and the page is drawn again at the new size. */
export function resizeWeb(name: string, width: number, height: number): void {
  for (const s of streams.values()) {
    if (s.name !== name || s.look !== 'web' || (s.width === width && s.height === height)) continue
    s.width = width
    s.height = height
    void webFrame(s)
  }
}

/** The size the web page of session `name` is drawn at, if a view of it is open. */
export function webSize(name: string): { width: number; height: number } | null {
  for (const s of streams.values()) if (s.name === name && s.look === 'web') return { width: s.width, height: s.height }
  return null
}

export function ack(view: number, count: number): void {
  const s = streams.get(view)
  if (!s) return
  s.inFlight = Math.max(0, s.inFlight - count)
  pump(s)
}

export function closeView(view: number): void {
  streams.delete(view)
}

/** The person copied in the page of a web session (`copied`). */
export function copiedIn(name: string): void {
  for (const s of streams.values()) if (s.name === name) s.sink({ type: 'copied' })
}

/** The session ended: every view of it gets `closed` as its last message. */
export function endSession(name: string, reason: string, code = 'client_disconnected'): void {
  for (const [view, s] of streams) {
    if (s.name !== name) continue
    const flush = () => {
      if (s.queue.length || s.inFlight) return setTimeout(flush, 30)
      s.sink({ type: 'closed', code, reason })
      streams.delete(view)
    }
    flush()
  }
}

/** Where the last pointer event and wheel landed, in desktop coordinates (the checks of the coordinate mapping). */
export const pointerSeen = { x: -1, y: -1, wheel: 0 }

/** `rdp_view_input` and `vnc_view_input`: only the kinds are counted, and where the pointer went; never which keys. A key
 * event that carries its character (`key`, which a VNC view sends) is also counted as `key-char`. */
export function input(events: RdpInput[]): number {
  for (const e of events) {
    const kind = e.type === 'combo' ? `combo:${e.name}` : e.type
    if (e.type === 'key' && e.key !== undefined) inputSeen['key-char'] = (inputSeen['key-char'] ?? 0) + 1
    inputSeen[kind] = (inputSeen[kind] ?? 0) + 1
    if (e.type === 'move') Object.assign(pointerSeen, { x: e.x, y: e.y })
    if (e.type === 'wheel' && e.vertical) pointerSeen.wheel = e.units
  }
  return 0
}
