// Why a desktop or a page ended, said once. The window's sentence for the code of the end (`desktop.end.<code>`) comes
// first; the text of the core's library is added only when it tells more, in the person's language where its wording is
// known (crates/rdp/src/error.rs, crates/vnc, crates/web; scripts/check-window-words.mjs compares them). This file imports
// nothing, so a script can run it.

/** What the library says, and the key of `desktop.why` that says it; '' when the sentence for the code has said it. */
const KNOWN: [string, string][] = [
  ['session disconnected by an administrator', 'adminDisconnect'],
  ['session ended by an administrator (logoff)', 'adminLogoff'],
  ['the user logged off', 'userLogoff'],
  ["the server's idle time limit elapsed", 'idleTimeout'],
  ["the server's session time limit elapsed", 'timeLimit'],
  ['the server is shutting down', 'shutdown'],
  ['the server is restarting', 'restart'],
  ['the server ended the connection (no reason given)', ''],
]
const NOT_ANSWERING = 'the server stopped answering'
/** Codes whose own sentence is the whole reason. Why a forward through a cluster or a cloud ended is said in the person's
 *  language by the session's row (web-ways.ts `tunnelEndText`), so the program's English text is not repeated here. */
const COMPLETE = new Set(['client_disconnected', 'agent_disconnected', 'host_refused', 'login_ended', 'core_stopped', 'ended_all', 'taken_over', 'connection_closed', 'tunnel_closed', 'forward_closed', 'browser_ended', 'view_message_invalid'])
/** Beginnings that repeat the code's sentence. */
const REPEATED = ['ended by the server: ', 'connection lost: ']

/** The words of the end: whether the code's sentence stands, and what is added to it (a key, or the library's text). */
export function endWords(code: string | null, reason: string | null): { sentence: boolean; why: { key: string } | { text: string } | null } {
  const said = reason?.trim() ?? ''
  if (!said || (code && COMPLETE.has(code))) return { sentence: true, why: null }
  // "For no recorded reason" cannot stand beside a reason.
  const sentence = Boolean(code && code !== 'ended')
  const known = KNOWN.find(([text]) => text === said)
  if (known) return known[1] ? { sentence, why: { key: known[1] } } : { sentence: true, why: null }
  if (said.startsWith(NOT_ANSWERING)) return { sentence, why: { key: 'notAnswering' } }
  const start = sentence ? REPEATED.find((p) => said.startsWith(p)) : undefined
  return { sentence, why: { text: start ? said.slice(start.length) : said } }
}
