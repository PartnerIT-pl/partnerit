// What a session or an agent is called in its card, its tab and the questions about it.
//
// A session is titled with its machine's name. Two machines may have one name (clones), and a name may say nothing of
// the machine the person typed (an IP address, another DNS name). Then the address of the connection stands beside the
// name, everywhere the session is named.
import type { SessionRow } from './api'

type T = (key: string, named?: Record<string, unknown>) => string

/** The address the session is connected to, without the account and the port; null where the row has none of its own. */
export function addressOf(s: SessionRow): string | null {
  if (s.kind === 'web' || s.kind === 'tunnel') return null
  // Through a tunnel the target is an address behind the SSH host (mostly localhost): the SSH host is the machine.
  const target = (s.vnc?.tunnelled && s.vnc.via) || s.target
  const at = target.slice(target.lastIndexOf('@') + 1)
  return (/^\[([^\]]+)\]/.exec(at)?.[1] ?? (at.split(':').length > 2 ? at : at.replace(/:\d+$/, ''))) || null
}

const plain = (name: string) => name.toLowerCase().replace(/\.$/, '')
const isIp = (name: string) => /^[\d.]+$/.test(name) || name.includes(':')

/** The machine in a session's title: a VNC server may add its display and account ("build-01:1 (demo-admin)"). */
const machineOf = (s: SessionRow) => (s.kind === 'vnc' ? s.host.replace(/^([\w.-]+):\d+\b.*$/, '$1') : s.host)

/** The address plainly belongs to the name: the same, or one is the short form of the other (`web-01`, `web-01.example.test`). */
export function belongs(name: string, address: string): boolean {
  const [a, b] = [plain(name), plain(address)]
  if (a === b) return true
  if (isIp(a) || isIp(b)) return false
  const [short, long] = a.length < b.length ? [a, b] : [b, a]
  return !short.includes('.') && long.startsWith(`${short}.`)
}

/** The address to show beside the session's name, or null: it belongs to the name and no other session has that name. */
export function addressBeside(s: SessionRow, all: SessionRow[]): string | null {
  const address = addressOf(s)
  if (!address || s.host === address) return null
  const twin = all.some((x) => x.kind !== 'tunnel' && !(x.core === s.core && x.kind === s.kind && x.name === s.name) && plain(x.host) === plain(s.host))
  return twin || !belongs(machineOf(s), address) ? address : null
}

/** A session's name with that address: "web-01 (192.0.2.10)". */
export function namedWithAddress(name: string, s: SessionRow | undefined, all: SessionRow[]): string {
  const address = s ? addressBeside(s, all) : null
  return address && !plain(name).includes(plain(address)) ? `${name} (${address})` : name
}

/** An agent is called after the folder it was started in, then its CLI: "demo-site · Claude Code". */
export function agentTitle(t: T, cli: string, directory: string | null | undefined): string {
  const name = t(`agent.cli.${cli}`)
  const folder = directory?.split(/[\\/]/).filter(Boolean).pop()
  return folder ? t('agent.tabTitle', { folder, cli: name }) : name
}
