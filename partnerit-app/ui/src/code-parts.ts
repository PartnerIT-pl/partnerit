// A sentence with literals in it (a command, a path, a variable's name) as parts, so that the literals can be shown as
// code while the catalogue keeps the whole sentence, with the literal's place where the language puts it. No imports:
// the page's checks run this file under Node (scripts/check-launch-texts.mjs).

export interface CodePart {
  text: string
  /** Shown as code (`<code class="core-literal">`). */
  code?: boolean
}

type T = (key: string, named?: Record<string, unknown>) => string

// Private-use characters around a literal's name: never in a catalogue entry or in a literal the backend sends.
const OPEN = ''
const CLOSE = ''

/**
 * The entry `key` with `named` filled in as words and `literals` as code parts. A literal the entry does not use is
 * left out; an empty text part is dropped.
 */
export function codeParts(t: T, key: string, literals: Record<string, string>, named: Record<string, unknown> = {}): CodePart[] {
  const marks = Object.fromEntries(Object.keys(literals).map((k) => [k, `${OPEN}${k}${CLOSE}`]))
  const text = t(key, { ...named, ...marks })
  const parts: CodePart[] = []
  for (const piece of text.split(OPEN)) {
    const end = piece.indexOf(CLOSE)
    if (end >= 0) {
      const name = piece.slice(0, end)
      parts.push({ text: literals[name] ?? '', code: true })
      if (end + 1 < piece.length) parts.push({ text: piece.slice(end + 1) })
    } else if (piece) {
      parts.push({ text: piece })
    }
  }
  return parts
}

/** The parts as one plain line (an audit summary, a tooltip). */
export const partsText = (parts: CodePart[]): string => parts.map((p) => p.text).join('')
