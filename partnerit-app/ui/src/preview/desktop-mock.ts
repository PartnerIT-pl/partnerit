// PREVIEW-ONLY: a fake RDP or VNC desktop stream for the development preview, in the format of src-tauri/src/rdp_view.rs
// (shared with the VNC view through desktop_view.rs): a
// `size` message, the desktop in JPEG tiles and a few raw rectangles (16-byte header, little-endian), a `pointer`
// message, and on request `closed`. It keeps the real window of three unacknowledged rectangles, so the page's
// acknowledgements are exercised. The picture is drawn here: for RDP a plain desktop with a fake server tool and a fake
// PowerShell window, for VNC a bare X desktop with one terminal (as the test image of tests/vnc); names are under
// example.test and nothing is real.
import type { RdpInput } from '../api'

const HEADER = 16
const WINDOW = 3

type Sink = (m: ArrayBuffer | { type: string; [k: string]: unknown }) => void

interface Stream {
  view: number
  name: string
  sink: Sink
  queue: ArrayBuffer[]
  inFlight: number
  width: number
  height: number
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

/** Draws the fake desktop of a session. */
function paint(width: number, height: number, host: string, look: 'windows' | 'x11' = 'windows'): HTMLCanvasElement {
  const c = document.createElement('canvas')
  c.width = width
  c.height = height
  if (look === 'x11') return paintX(c, host)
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

function header(format: number, last: boolean, x: number, y: number, w: number, h: number, dw: number, dh: number): Uint8Array {
  const b = new Uint8Array(HEADER)
  const v = new DataView(b.buffer)
  v.setUint8(0, format)
  v.setUint8(1, last ? 1 : 0)
  ;[x, y, w, h, dw, dh, 0].forEach((n, i) => v.setUint16(2 + i * 2, n, true))
  return b
}

async function jpegTile(src: HTMLCanvasElement, x: number, y: number, w: number, h: number, last: boolean): Promise<ArrayBuffer> {
  const tile = document.createElement('canvas')
  tile.width = w
  tile.height = h
  tile.getContext('2d')!.drawImage(src, x, y, w, h, 0, 0, w, h)
  const blob = await new Promise<Blob>((r) => tile.toBlob((b) => r(b!), 'image/jpeg', 0.8))
  const body = new Uint8Array(await blob.arrayBuffer())
  const out = new Uint8Array(HEADER + body.length)
  out.set(header(2, last, x, y, w, h, src.width, src.height))
  out.set(body, HEADER)
  return out.buffer
}

function rawRect(src: HTMLCanvasElement, x: number, y: number, w: number, h: number, last: boolean): ArrayBuffer {
  const px = src.getContext('2d')!.getImageData(x, y, w, h).data
  const out = new Uint8Array(HEADER + px.length)
  out.set(header(1, last, x, y, w, h, src.width, src.height))
  out.set(px, HEADER)
  return out.buffer
}

function pump(s: Stream): void {
  while (s.inFlight < WINDOW && s.queue.length) {
    s.inFlight++
    s.sink(s.queue.shift()!)
  }
}

/** `rdp_view_open` and `vnc_view_open`: starts a stream of the session's desktop to `sink`. */
export function openView(name: string, size: { width: number; height: number }, host: string, sink: Sink, look: 'windows' | 'x11' = 'windows'): number {
  const view = nextView++
  const s: Stream = { view, name, sink, queue: [], inFlight: 0, width: size.width, height: size.height }
  streams.set(view, s)
  void (async () => {
    const picture = paint(size.width, size.height, host, look)
    sink({ type: 'size', width: size.width, height: size.height })
    // The whole desktop first, in four tiles (JPEG), then two small changes (raw), as the real stream does.
    const hw = Math.ceil(size.width / 2), hh = Math.ceil(size.height / 2)
    const tiles: [number, number, number, number][] = [
      [0, 0, hw, hh],
      [hw, 0, size.width - hw, hh],
      [0, hh, hw, size.height - hh],
      [hw, hh, size.width - hw, size.height - hh],
    ]
    for (const [i, [x, y, w, h]] of tiles.entries()) s.queue.push(await jpegTile(picture, x, y, w, h, i === tiles.length - 1))
    s.queue.push(rawRect(picture, 16, size.height - 32, 24, 24, false), rawRect(picture, size.width - 80, size.height - 32, 72, 24, true))
    pump(s)
    sink({ type: 'pointer', x: Math.round(size.width * 0.5), y: Math.round(size.height * 0.36), visible: true })
  })()
  return view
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
