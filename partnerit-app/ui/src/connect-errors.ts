// Why an RDP or VNC connection failed, in the person's language and with what to do. The core sends the kind
// `connect_failed` with a fixed English sentence (crates/rdp/src/error.rs and crates/vnc/src/error.rs,
// `ConnectError::message`), written for agents and the audit log; the ones a person meets most are known here by their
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
]

/** The catalogue key (`connect.error.<key>`) of a failure's English detail, when the page knows it. */
export const connectErrorKey = (detail: string): string | null => KNOWN.find(([re]) => re.test(detail))?.[1] ?? null
