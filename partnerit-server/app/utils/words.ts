// A command cut into its words, so that a short one (an option, a name) goes to the next line whole and only a longer one, a path or an
// address, breaks inside.
export interface Word {
  text: string
  /** The word stays in one piece while the line has room for it. */
  short: boolean
}

/** The longest word that stays whole: a column of a table is made at least as wide. */
const WHOLE = 22

/** `parts`: a longer word is cut after `,` `/` `;` `=` `|` and `:` too, so that a list of names breaks between two of them. */
export function wordsOf(text: string, parts = false): Word[] {
  return text
    .split(/(\s+)/)
    .flatMap((word) => (parts && word.length > WHOLE ? word.split(/(?<=[,/;=|:])(?![,/;=|:])/) : [word]))
    .filter(Boolean)
    .map((word) => ({ text: word, short: word.length <= WHOLE && word.trim() !== '' }))
}
