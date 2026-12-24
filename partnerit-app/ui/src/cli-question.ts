// Whether the CLI of an agent shows a question of its own on its screen, read from the lines of its terminal (ask-agent.ts).
// An Enter would answer it. A heuristic: it may see a question where there is none, never the other way round on a screen
// these patterns know.
const QUESTION = [/\btrust\b/i, /\bdo you want\b/i, /\bwould you like\b/i, /\bproceed\?/i, /[([]y\/n[)\]]/i, /(?:^|\s)[❯›>]\s*1[.)]\s/]

/** The part of a terminal's buffer that is read (xterm.js `IBuffer`). */
export interface ScreenBuffer {
  /** The first line of the screen the program draws on, wherever the person has scrolled. */
  baseY: number
  getLine(y: number): { translateToString(trimRight?: boolean): string } | undefined
}

/** A question of the CLI is near the end of its screen: in one of this many lines. */
const TAIL = 12

/** The non-empty lines of the screen the program draws on now, not of the part the person has scrolled to. */
export function screenLines(b: ScreenBuffer, rows: number): string[] {
  const lines: string[] = []
  for (let i = b.baseY; i < b.baseY + rows; i++) {
    const text = b.getLine(i)?.translateToString(true).trim()
    if (text) lines.push(text)
  }
  return lines
}

const squeeze = (s: string): string => s.replace(/\s+/g, ' ').trim()
/** The frame and the prompt sign a CLI draws around its input line. */
const bare = (line: string): string => squeeze(line.replace(/^[\s\u2500-\u257F❯›>]+|[\s\u2500-\u257F]+$/g, ''))

/** The line was on the screen before, in the same place of the text: every line that is still above it was above it then. The
 *  same words under other lines are a new question (a CLI asks each time in the same way). */
const wasThere = (lines: string[], i: number, before: string[]): boolean =>
  before.some((_, j) => j >= i && lines.slice(0, i + 1).every((line, k) => squeeze(line) === squeeze(before[j - i + k]!)))

/**
 * `lines`: the screen (`screenLines`).
 * `typed`: the text just pasted into the CLI. A line that is a part of it is the task's own words, not a question.
 * `before`: the screen the person has seen already (what stood there before the paste). A line of them is no new question.
 */
export function showsQuestion(lines: string[], typed = '', before: string[] = []): boolean {
  const own = squeeze(typed)
  return lines.some((line, i) => i >= lines.length - TAIL && QUESTION.some((q) => q.test(line)) && !(own && bare(line) && own.includes(bare(line))) && !wasThere(lines, i, before))
}
