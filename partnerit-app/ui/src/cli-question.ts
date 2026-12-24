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

/** The last non-empty lines of the screen the program draws on now, not of the part the person has scrolled to. */
export function screenTail(b: ScreenBuffer, rows: number, n = 12): string[] {
  const lines: string[] = []
  for (let i = b.baseY; i < b.baseY + rows; i++) {
    const text = b.getLine(i)?.translateToString(true).trim()
    if (text) lines.push(text)
  }
  return lines.slice(-n)
}

const squeeze = (s: string): string => s.replace(/\s+/g, ' ').trim()
/** The frame and the prompt sign a CLI draws around its input line. */
const bare = (line: string): string => squeeze(line.replace(/^[\s\u2500-\u257F❯›>]+|[\s\u2500-\u257F]+$/g, ''))

/** `typed`: the text just pasted into the CLI. A line that is a part of it is the task's own words, not a question. */
export function showsQuestion(lines: string[], typed = ''): boolean {
  const own = squeeze(typed)
  return lines.some((line) => QUESTION.some((q) => q.test(line)) && !(own && bare(line) && own.includes(bare(line))))
}
