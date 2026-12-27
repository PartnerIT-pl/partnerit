// The serial port of a device's console, as its fields hold it (SerialFields.vue), and the settings of the line as the
// core writes them (`9600 8N1`, `115200 7E1 rtscts`; crates/console/src/serial.rs). It imports types only, so that
// scripts/check-serial-line.mjs can run it.
import type { SerialLine, SerialPort } from './api'

export interface SerialDraft {
  /** The port by its stable name; empty until one is chosen. */
  port: string
  /** The speed as typed or chosen. */
  baud: string
  /** The device file behind the chosen port, once the list has said it: `/dev/ttyUSB0`. */
  device?: string
  dataBits: number
  parity: 'none' | 'odd' | 'even'
  stopBits: number
  flow: 'none' | 'rtscts' | 'xonxoff'
  /** The computer says "ready" on DTR and RTS when the port opens. Not a part of a recorded way in. */
  readyLines: boolean
}

export const MIN_BAUD = 50
export const MAX_BAUD = 12_000_000

export const emptySerial = (port = ''): SerialDraft => ({ port, baud: '9600', dataBits: 8, parity: 'none', stopBits: 1, flow: 'none', readyLines: true })

const PARITY = { N: 'none', O: 'odd', E: 'even' } as const
const LETTER = { none: 'N', odd: 'O', even: 'E' } as const

/** The recorded settings as fields; the defaults for what cannot be read. */
export function serialDraft(port: string | null | undefined, line: string | null | undefined): SerialDraft {
  const d = emptySerial(port ?? '')
  const m = /^(\d+) ([5-8])([NOE])([12])(?: (rtscts|xonxoff))?$/.exec(line?.trim() ?? '')
  return m ? { ...d, baud: m[1], dataBits: Number(m[2]), parity: PARITY[m[3] as keyof typeof PARITY], stopBits: Number(m[4]), flow: (m[5] as SerialDraft['flow'] | undefined) ?? 'none' } : d
}

/** The frame in the short form every device's manual uses: `8N1`. */
export const frameText = (d: SerialDraft): string => `${d.dataBits}${LETTER[d.parity]}${d.stopBits}`

/** As the core writes and reads it. */
export const lineText = (d: SerialDraft): string => `${Number(d.baud)} ${frameText(d)}${d.flow === 'none' ? '' : ` ${d.flow}`}`

/** What `user_console_open` takes. */
export const lineArgs = (d: SerialDraft): SerialLine => ({ baud: Number(d.baud), dataBits: d.dataBits, parity: d.parity, stopBits: d.stopBits, flow: d.flow, readyLines: d.readyLines })

export function validBaud(text: string): boolean {
  return /^\d+$/.test(text.trim()) && Number(text) >= MIN_BAUD && Number(text) <= MAX_BAUD
}

/** What the adapter says it is; null for a port that is not on USB. */
export function adapterText(p: SerialPort): string | null {
  if (!p.usb) return null
  const words = [p.usb.vendor, p.usb.product].filter(Boolean).join(' ')
  return words || `${p.usb.vendor_id}:${p.usb.product_id}`
}

/** A port in a title or a sentence: the last part of its name, `ttyUSB0` where the list gives the device. */
export const portName = (port: string): string => port.split('/').pop() || port

/** What a serial console's row is called: the core names it after the port's stable name, which is long; people know the device. */
export function shortHost<T extends { host: string; target: string; console?: { interface: string; device: string | null } | null }>(row: T): T {
  const c = row.console
  return c?.interface === 'serial' && c.device && row.host === portName(row.target) ? { ...row, host: portName(c.device) } : row
}

/** The account of a core's label, `account@computer (instance)`. */
export const accountOf = (label: string | null | undefined): string | null => /^([^@\s]+)@/.exec(label ?? '')?.[1] ?? null

/** What the core says about a port it did not open (`OpenError::advice`), for the parts of the window's own sentence. */
export const deniedGroup = (detail: string): string | null => /belongs to the group '([^']+)'/.exec(detail)?.[1] ?? null
export const busyProgram = (detail: string): string | null => / is in use by the program (.+?)\. Two programs/.exec(detail)?.[1] ?? null
/** A way in that names another core's computer. */
export const otherCore = (detail: string): string | null => /computer of the core (.+?\([^)]*\)), and this core/.exec(detail)?.[1] ?? null

/** The command that lets an account use the ports of a group; null when a name is not one a shell takes as it is. */
export function groupCommand(group: string | null, account: string | null): string | null {
  const plain = (s: string) => /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(s)
  return group && plain(group) && account && plain(account) ? `sudo usermod -aG ${group} ${account}` : null
}
