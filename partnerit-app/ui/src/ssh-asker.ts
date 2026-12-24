// Whose password `ssh` asks for, as its own question says it: `user@host's password:`, or `(user@host) ` before the words of a
// server. A server on the way (ProxyJump, a ProxyCommand that runs ssh) is asked for by the same ssh through the same window,
// under the session or the link of the server behind it, so what the window knows can name the wrong one. Its name can also
// differ because the person's ssh settings give the host another one (HostName): the window cannot tell the two apart, so it
// names the server ssh names and says that it is not the one expected.

export interface Asker {
  account: string
  host: string
}

/** ssh's own cut of the two names in the question (sshconnect2.c, "%.30s@%.128s's password: "). */
const ACCOUNT_MAX = 30
const HOST_MAX = 128

/** The account and the server the question is for, or null when its words do not name them. */
export function askerOf(kind: string, text: string): Asker | null {
  // After a wrong password the question can follow a line of ssh's; its own words are the last line.
  const line = (kind === 'password' ? text.trimEnd().split('\n').pop()! : text).trim()
  const m = kind === 'password' ? /^(.+)@([^@\s]+)'s password:$/.exec(line) : kind === 'keyboard_interactive' ? /^\(([^()]+)@([^@\s()]+)\) /.exec(line) : null
  return m ? { account: m[1], host: m[2] } : null
}

/** The account and the host of `ssh <destination>`: `host`, `user@host`, `user@host:port`, `ssh://user@host:port`, `[2001:db8::1]:22`. */
export function destinationParts(destination: string): { account: string | null; host: string } {
  const text = destination.trim().replace(/^ssh:\/\//i, '').replace(/\/$/, '')
  const at = text.lastIndexOf('@')
  const rest = text.slice(at + 1)
  const host = /^\[([^\]]+)\](?::\d+)?$/.exec(rest)?.[1] ?? (/^[^:]+:\d+$/.test(rest) ? rest.slice(0, rest.indexOf(':')) : rest)
  return { account: at < 0 ? null : text.slice(0, at), host }
}

/** The question is not, or not certainly, for the server the window expects. An account nobody named is not compared. */
export function anotherAsker(asked: Asker, expected: { account: string | null; host: string }): boolean {
  if (asked.host.toLowerCase() !== expected.host.toLowerCase().slice(0, HOST_MAX)) return true
  return Boolean(expected.account) && asked.account !== expected.account!.slice(0, ACCOUNT_MAX)
}
