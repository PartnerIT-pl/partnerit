// The release notes of a version (the body of its GitHub release, job-96h4) read into plain data for the "What's new?"
// dialog (WhatsNewDialog.vue, ReleaseNotesText.ts).
//
// The body comes from GitHub, so it is not trusted. It is never parsed as HTML and never reaches `innerHTML`: this
// module reads the few constructs the notes use (the format of .claude/agents/release-notes-writer.md, and the plain
// "## New / Changed / Fixed" of the releases before it) and returns blocks of text; the component builds elements and
// text nodes from them. The subset:
//   - paragraphs (lines that follow each other), `#`, `##` and `###` headings, `-`, `*` and `1.` lists;
//   - inside a line: `**strong**`, `` `code` ``, `[text](url)` and a bare address;
//   - a `<details><summary>…</summary> … </details>` block (the list of commits), read as a folded part with the text of
//     its summary, its tags dropped;
//   - an HTML comment is dropped, as GitHub does.
// Everything else, other HTML included, stays the literal text it is. A link keeps its address only when it is https;
// any other address (javascript:, file:, http:, a relative one) leaves its text alone, not clickable.
// The line "Link protocol: …" is for the people who match a window with a core, not for this dialog: it is dropped.

export type Inline =
  | { t: 'text'; v: string }
  | { t: 'strong'; c: Inline[] }
  | { t: 'code'; v: string }
  | { t: 'link'; v: string; url: string }

export type Block =
  | { type: 'heading'; depth: 1 | 2 | 3; emoji: string; text: Inline[] }
  | { type: 'paragraph'; text: Inline[] }
  | { type: 'list'; ordered: boolean; items: Inline[][] }
  | { type: 'details'; summary: string; blocks: Block[] }

const HEADING = /^(#{1,6})\s+(.*?)\s*#*\s*$/
const BULLET = /^\s{0,3}[-*+]\s+(.*)$/
const NUMBERED = /^\s{0,3}\d{1,3}[.)]\s+(.*)$/
const TECHNICAL = /^link protocol:/i
/** One emoji at the start of a heading ("✨ New", "⚠️ Known issues"): kept apart, so it is not read out as a word. */
const LEAD_EMOJI = /^((?:\p{Extended_Pictographic}|\p{Regional_Indicator})(?:\uFE0F|\u200D(?:\p{Extended_Pictographic})|\p{Emoji_Modifier})*\uFE0F?)\s+/u

/** An address that may be opened: https only, parsed by the platform. */
export function safeUrl(raw: string): string | null {
  try {
    const u = new URL(raw)
    return u.protocol === 'https:' && u.hostname ? u.href : null
  } catch {
    return null
  }
}

// `code` first, so nothing inside it is read; then a link, a bare address and strong text.
const INLINE = /(`[^`\n]+`|\[([^\]\n]+)\]\(([^)\s]+)\)|\bhttps?:\/\/[^\s<>()]+|\*\*(?=\S)(.+?)(?<=\S)\*\*)/g

export function inline(text: string): Inline[] {
  const out: Inline[] = []
  const push = (v: string) => {
    if (!v) return
    const last = out[out.length - 1]
    if (last?.t === 'text') last.v += v
    else out.push({ t: 'text', v })
  }
  let last = 0
  for (const m of text.matchAll(INLINE)) {
    const part = m[0]
    let rest = ''
    push(text.slice(last, m.index))
    if (part.startsWith('`')) out.push({ t: 'code', v: part.slice(1, -1) })
    else if (part.startsWith('[')) {
      const url = safeUrl(m[3])
      if (url) out.push({ t: 'link', v: m[2], url })
      else push(m[2])
    } else if (part.startsWith('**')) out.push({ t: 'strong', c: inline(m[4]) })
    else {
      // A bare address: the punctuation that ends a sentence is not part of it.
      const trail = /[.,;:!?'"]+$/.exec(part)?.[0] ?? ''
      const address = part.slice(0, part.length - trail.length)
      rest = trail
      const url = safeUrl(address)
      if (url) out.push({ t: 'link', v: address, url })
      else push(address)
    }
    push(rest)
    last = m.index + part.length
  }
  push(text.slice(last))
  return out
}

/** The text of a piece of HTML for the summary of a folded part: its tags dropped, the usual entities read. */
function plainText(html: string): string {
  return html
    .replace(/<[^>]*>/g, '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&')
    .trim()
}

const isBlockStart = (line: string) => HEADING.test(line) || BULLET.test(line) || NUMBERED.test(line) || /^\s*<(details|!--)/i.test(line)

export function parseNotes(body: string, depth = 0): Block[] {
  const blocks: Block[] = []
  const lines = body.replace(/\r\n?/g, '\n').split('\n')
  let i = 0
  while (i < lines.length) {
    const line = lines[i]
    const trimmed = line.trim()
    if (!trimmed || TECHNICAL.test(trimmed)) {
      i++
      continue
    }
    // An HTML comment: dropped with everything up to its end.
    if (trimmed.startsWith('<!--')) {
      while (i < lines.length && !lines[i].includes('-->')) i++
      i++
      continue
    }
    // A folded part (the list of commits). One level only: a part inside it is read as its text.
    if (depth === 0 && /^<details[\s>]/i.test(trimmed)) {
      const inside: string[] = []
      let rest = trimmed.replace(/^<details[^>]*>/i, '')
      let summary = ''
      for (;;) {
        const s = /<summary[^>]*>([\s\S]*?)<\/summary>/i.exec(rest)
        if (s && !summary) {
          summary = plainText(s[1])
          rest = rest.replace(s[0], '')
        }
        const end = rest.search(/<\/details>/i)
        if (end >= 0) {
          inside.push(rest.slice(0, end))
          i++
          break
        }
        inside.push(rest)
        i++
        if (i >= lines.length) break
        rest = lines[i]
      }
      blocks.push({ type: 'details', summary, blocks: parseNotes(inside.join('\n'), depth + 1) })
      continue
    }
    const heading = HEADING.exec(trimmed)
    if (heading) {
      const level = Math.min(3, heading[1].length) as 1 | 2 | 3
      const emoji = LEAD_EMOJI.exec(heading[2])?.[1] ?? ''
      blocks.push({ type: 'heading', depth: level, emoji, text: inline(heading[2].slice(emoji ? LEAD_EMOJI.exec(heading[2])![0].length : 0)) })
      i++
      continue
    }
    if (BULLET.test(line) || NUMBERED.test(line)) {
      const ordered = !BULLET.test(line)
      const marker = ordered ? NUMBERED : BULLET
      const items: string[] = []
      while (i < lines.length) {
        const item = marker.exec(lines[i])
        if (item) items.push(item[1])
        // A line set in under an item continues it.
        else if (/^\s{2,}\S/.test(lines[i]) && items.length && !(BULLET.test(lines[i]) || NUMBERED.test(lines[i]))) items[items.length - 1] += ` ${lines[i].trim()}`
        else break
        i++
      }
      blocks.push({ type: 'list', ordered, items: items.filter((it) => !TECHNICAL.test(it.trim())).map((it) => inline(it.trim())) })
      continue
    }
    // A paragraph: this line (a block start that no rule above took, as a folded part inside a folded part, stays text)
    // and the lines that follow it.
    const para: string[] = [trimmed]
    i++
    while (i < lines.length && lines[i].trim() && !isBlockStart(lines[i])) {
      if (!TECHNICAL.test(lines[i].trim())) para.push(lines[i].trim())
      i++
    }
    if (para.length) blocks.push({ type: 'paragraph', text: inline(para.join(' ')) })
  }
  return blocks
}
