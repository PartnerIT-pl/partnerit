// Why an RDP or VNC connection failed, in the person's language and with what to do. The core sends the kind
// `connect_failed` with a fixed English sentence (crates/rdp/src/error.rs and crates/vnc/src/error.rs,
// `ConnectError::message`; a desktop too large comes from the code that makes its picture, as a protocol error), written for agents and the audit log; the ones a person meets most are known here by their
// fixed words, as launch-texts.ts does for the launch of an agent. An unknown one is shown as the core wrote it.
//
// scripts/check-connect-errors.mjs compares them with the Rust sources, so this file imports nothing.

export const KNOWN: readonly [RegExp, string][] = [
  [/connection refused: nothing listens/, 'refused'],
  [/server unreachable:/, 'unreachable'],
  [/: timed out during /, 'timedOut'],
  [/authentication failed:/, 'authentication'],
  [/too many authentication attempts:/, 'tooMany'],
  [/server certificate not trusted/, 'notTrusted'],
  [/server certificate changed:/, 'changed'],
  [/not a VNC server/, 'notVnc'],
  [/no supported security type:/, 'security'],
  [/the account is locked out|the account is disabled|the account has expired/, 'account'],
  [/the password has expired|the password must be changed/, 'passwordExpired'],
  [/no right to log on remotely/, 'noRight'],
  [/another account is signed in|refused to let its session go/, 'busy'],
  [/another account of this computer listens on that port \((?<account>.+)\); nothing was sent/, 'foreignListener'],
  // The VNC library refuses an empty desktop (0 pixels wide or high) and one too large with the same error.
  [/a desktop size this VNC client does not open/, 'desktopSizeVnc'],
  [/the server set a desktop of (?<size>.+) pixels; this client opens/, 'desktopTooLarge'],
  // A desktop without any pixels has the same sentence and is not too large: it is shown as the core wrote it.
  [/the server announced a desktop of (?!0x)(?!\d+x0 )(?<size>.+) pixels; this client opens/, 'desktopTooLarge'],
]

/** The catalogue key (`connect.error.<key>`) of a failure's English detail, when the page knows it, and what the sentence
 *  names (the account that listens, the size of the desktop) for the text's placeholders. */
export function connectError(detail: string): { key: string; named: Record<string, string> } | null {
  for (const [re, key] of KNOWN) {
    const m = re.exec(detail)
    if (m) return { key, named: { ...m.groups } }
  }
  return null
}
