// The English sentences the core adds to a question of its own: the page takes them out of the text they stand in and
// says them in the person's language, as a warning of their own. No imports, so scripts/check-core-sentences.mjs can run
// this and compare the sentences with the Rust sources; a sentence that changes there stays in the text as it is.

/** Behind the error's name in a certificate question (crates/web-tools/src/manager.rs, `ask_certificate`). */
export const CERTIFICATES_UNREAD = ' (the certificates accepted before could not be read, so a changed certificate cannot be told from a new one)'

/** The error of a certificate question: its name, and whether the certificates accepted before could not be read. */
export function certificateError(error: string | null | undefined): { name: string; unread: boolean } {
  const e = error ?? ''
  return e.endsWith(CERTIFICATES_UNREAD) ? { name: e.slice(0, -CERTIFICATES_UNREAD.length), unread: true } : { name: e, unread: false }
}

/** In the text of su's question, behind the session's name (crates/ssh/src/manager.rs, `su`). */
export const SU_USED =
  '. Commands already ran in this session, and a program they left there could read what you type: for certainty cancel, and let the agent connect again and ask first'

/** The text of su's question without that sentence, and whether it was there. Only the core's own place counts: what follows
 *  " - " is the agent's purpose. */
export function suText(text: string): { text: string; used: boolean } {
  const at = text.indexOf(SU_USED)
  const purpose = text.indexOf(' - ', text.indexOf('(su - ') + '(su - '.length)
  if (at < 0 || (purpose >= 0 && purpose < at)) return { text, used: false }
  return { text: text.slice(0, at) + text.slice(at + SU_USED.length), used: true }
}
