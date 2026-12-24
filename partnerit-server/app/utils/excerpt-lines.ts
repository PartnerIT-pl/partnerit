// The lines of an excerpt around a detected secret, cut into pieces for the page: the same rules as the window's
// partnerit-app/ui/src/excerpt-lines.ts. The text comes from a file, a command or
// a program's output, so nothing in it is trusted: a character that would move, hide or reorder what stands beside it (a
// control character, a direction mark, a zero-width one) is shown as its code, "U+202E". The pieces are drawn as text nodes.

/** Control characters except the tab, soft hyphen, direction marks and isolates, zero-width and other invisible ones. */
// eslint-disable-next-line no-control-regex
const UNSEEN = /[\u0000-\u0008\u000A-\u001F\u007F-\u009F\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u2028-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF0-\uFFFB]|\uDB40[\uDC00-\uDFFF]/g

export interface Piece {
  text: string
  /** The piece is the code of a character that cannot be seen. */
  code?: true
}

export interface ExcerptPart {
  /** The part belongs to the marked value. */
  value: boolean
  /** The value starts, or ends, with this part: a value of several lines has one part on each. */
  first: boolean
  last: boolean
  pieces: Piece[]
}

export interface ExcerptLine {
  number: number
  parts: ExcerptPart[]
}

export function pieces(text: string): Piece[] {
  const out: Piece[] = []
  let at = 0
  for (const m of text.matchAll(UNSEEN)) {
    if (m.index > at) out.push({ text: text.slice(at, m.index) })
    out.push({ text: `U+${m[0].codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`, code: true })
    at = m.index + m[0].length
  }
  if (at < text.length) out.push({ text: text.slice(at) })
  return out
}

/** The same for a text of several lines that keeps its line ends (a value shown with `white-space: pre-wrap`). */
export const blockPieces = (text: string): Piece[] => text.split('\n').flatMap((line, i) => (i ? [{ text: '\n' }, ...pieces(line)] : pieces(line)))

/** `mark` counts UTF-16 units, like `slice`; one outside the text marks nothing. */
export function excerptLines(text: string, mark: { start: number; end: number } | null, firstLine: number): ExcerptLine[] {
  const m = mark && mark.start >= 0 && mark.start < mark.end && mark.end <= text.length ? mark : null
  const out: ExcerptLine[] = []
  // The line end after the last line starts no further line.
  const lines = text.replace(/\r?\n$/, '').split('\n')
  let at = 0
  for (const [i, raw] of lines.entries()) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw
    const parts: ExcerptPart[] = []
    const add = (from: number, to: number, value: boolean) => {
      if (from < to) parts.push({ value, first: false, last: false, pieces: pieces(line.slice(from, to)) })
    }
    const start = m ? Math.min(Math.max(m.start - at, 0), line.length) : line.length
    const end = m ? Math.min(Math.max(m.end - at, 0), line.length) : line.length
    add(0, start, false)
    add(start, end, true)
    add(end, line.length, false)
    out.push({ number: firstLine + i, parts })
    at += raw.length + 1
  }
  const marked = out.flatMap((l) => l.parts).filter((p) => p.value)
  const [first, last] = [marked[0], marked[marked.length - 1]]
  if (first && last) {
    first.first = true
    last.last = true
  }
  return out
}
