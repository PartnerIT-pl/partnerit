// What the forms and the failures of a sign-in with a Microsoft Entra account go by (job-eblc). No imports: the check
// scripts/check-entra.mjs runs these rules and compares the codes with the Rust source.

/** How the person signs in to a remote desktop. */
export type SignInWay = 'password' | 'entra'

const GUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/

/** The computer's name in Microsoft Entra that a host name, a full DNS name or a device ID gives, or null when it gives none
 *  (an IP address, localhost). The same rule as `Device::parse` (crates/rdp/src/entra.rs), so the form says it first. */
export function deviceFrom(text: string): string | null {
  const s = text.trim().replace(/\.+$/, '')
  if (GUID.test(s)) return s.toLowerCase()
  if (IPV4.test(s) || s.length > 253 || !/^[a-z0-9._-]+$/i.test(s)) return null
  const label = s.split('.')[0]
  return label && label.length <= 63 && label.toLowerCase() !== 'localhost' ? label : null
}

/** An Entra account is `user@example.com`. */
export function isEntraAccount(text: string): boolean {
  const [user, org, ...rest] = text.trim().split('@')
  return Boolean(user && org) && !rest.length && !/[\s\\]/.test(text.trim())
}

/** The other way to sign in, when this failure means that the server takes only that one. */
export const otherWay = (kind: string | undefined): SignInWay | null => (kind === 'entra_required' ? 'entra' : kind === 'entra_not_offered' ? 'password' : null)

/** Microsoft's or the server's number in a failure's English detail (`AADSTS53003`, `0x80090308`): an administrator needs it. */
export const errorNumber = (detail: string): string | null => /\bAADSTS\d+|\b0x[0-9A-F]{8}\b/.exec(detail)?.[0] ?? null

/** The keys that select a browser's address and copy it, on this computer (`navigator.platform`). */
export function addressKeys(platform: string): { select: string; copy: string } {
  const held = /^Mac/i.test(platform) ? 'Cmd' : 'Ctrl'
  return { select: `${held}+L`, copy: `${held}+C` }
}
