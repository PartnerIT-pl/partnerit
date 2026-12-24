// What the page keeps of the output of an installation: the other computer decides how much it sends and how fast, so what
// is kept and how often it is drawn have bounds of their own. Lines are collected as they come and given to the view a few
// times a second (core-install.ts); only the end of the output is kept. No import: scripts/check-install-output.mjs runs it.

/** How many lines, and how many characters in all, the run's view keeps. */
export const MAX_LINES = 2000
export const MAX_CHARS = 200_000
/** A longer line is cut, with a mark. */
export const MAX_LINE = 2000
/** How often the view is given the new lines. */
export const DRAW_MS = 200

export interface OutputLine {
  step: number
  line: string
}

export class InstallOutput {
  private lines: OutputLine[] = []
  private start = 0
  private chars = 0
  /** Lines dropped from the start because only the last ones are kept. */
  dropped = 0

  add(step: number, line: string): void {
    const kept = line.length > MAX_LINE ? `${line.slice(0, MAX_LINE)}…` : line
    this.lines.push({ step, line: kept })
    this.chars += kept.length
    while (this.lines.length - this.start > MAX_LINES || this.chars > MAX_CHARS) {
      this.chars -= this.lines[this.start]!.line.length
      this.start++
      this.dropped++
    }
    // The dropped ones are let go in one piece, so each line costs the same however many came before it.
    if (this.start > MAX_LINES) {
      this.lines = this.lines.slice(this.start)
      this.start = 0
    }
  }

  /** The lines kept now, for the view. */
  shown(): OutputLine[] {
    return this.lines.slice(this.start)
  }
}
