// The generated document of the knowledge base (`ARCHITECTURE.md`) as formatted text.
//
// The document is Markdown that the application writes itself (crates/kb/src/render.rs), but the values in it were
// read from servers, so the text is not trusted. It is therefore never parsed as HTML and never reaches `innerHTML`:
// this component reads the few constructs the generator writes (headings, paragraphs, bullet lists, pipe tables,
// `**strong**`, `` `code` ``, a hard line break, the comment line before the notes) and builds elements and text nodes
// from them. Everything else, raw HTML and Markdown links and images included, stays the literal text it is. A marker
// of a redacted secret (`[REDACTED:<type>:<n>]`) is set apart, so it is not taken for a value.
//
// The document's headings start one level below the heading of the pane that shows it (`level`).
import { defineComponent, h, type VNode } from 'vue'

type Block =
  | { type: 'heading'; depth: number; text: string }
  | { type: 'paragraph'; lines: string[] }
  | { type: 'list'; items: string[][] }
  | { type: 'table'; head: string[]; rows: string[][] }
  | { type: 'rule' }

const HEADING = /^(#{1,6})\s+(.*)$/
const ITEM = /^[-*]\s+(.*)$/
const TABLE_RULE = /^\|(\s*:?-+:?\s*\|)+\s*$/

/** The cells of one table line; `\|` is a bar inside a cell. */
function cells(line: string): string[] {
  const out: string[] = []
  let cell = ''
  const body = line.trim().replace(/^\|/, '').replace(/\|$/, '')
  for (let i = 0; i < body.length; i++) {
    if (body[i] === '\\' && body[i + 1] === '|') {
      cell += '|'
      i++
    } else if (body[i] === '|') {
      out.push(cell.trim())
      cell = ''
    } else cell += body[i]
  }
  out.push(cell.trim())
  return out
}

export function parseBlocks(text: string): Block[] {
  const blocks: Block[] = []
  // The generator ends its lines with `\n`. A carriage return alone comes from a value, which must not start a line of its own.
  const lines = text.replace(/\r\n/g, '\n').replace(/\r/g, ' ').split('\n')
  let i = 0
  while (i < lines.length) {
    const line = lines[i]
    if (!line.trim()) {
      i++
      continue
    }
    // A comment of the generator (the line before the notes): a rule in the formatted view, its text in the source.
    if (line.trimStart().startsWith('<!--')) {
      while (i < lines.length && !lines[i].includes('-->')) i++
      i++
      blocks.push({ type: 'rule' })
      continue
    }
    const heading = HEADING.exec(line)
    if (heading) {
      blocks.push({ type: 'heading', depth: heading[1].length, text: heading[2].trim() })
      i++
      continue
    }
    if (line.startsWith('|') && i + 1 < lines.length && TABLE_RULE.test(lines[i + 1])) {
      const head = cells(line)
      const rows: string[][] = []
      i += 2
      while (i < lines.length && lines[i].startsWith('|')) rows.push(cells(lines[i++]))
      blocks.push({ type: 'table', head, rows })
      continue
    }
    if (ITEM.test(line)) {
      const items: string[][] = []
      while (i < lines.length) {
        const item = ITEM.exec(lines[i])
        if (item) items.push([item[1]])
        // A line set in under an item continues it (after a hard break).
        else if (/^\s{2,}\S/.test(lines[i]) && items.length) items[items.length - 1].push(lines[i].trim())
        else break
        i++
      }
      blocks.push({ type: 'list', items })
      continue
    }
    const para: string[] = []
    while (i < lines.length && lines[i].trim() && !HEADING.test(lines[i]) && !ITEM.test(lines[i]) && !lines[i].startsWith('|') && !lines[i].trimStart().startsWith('<!--')) para.push(lines[i++])
    if (para.length) blocks.push({ type: 'paragraph', lines: para })
    else i++
  }
  return blocks
}

const INLINE = /(``\s?.+?\s?``|`[^`]+`|\*\*[^*]+\*\*|\[REDACTED:[^\]\s]*\])/g

/** Text with its strong parts, code and redaction markers; never anything but those elements and text nodes. */
function inline(text: string): (VNode | string)[] {
  const out: (VNode | string)[] = []
  let last = 0
  for (const m of text.matchAll(INLINE)) {
    if (m.index > last) out.push(text.slice(last, m.index))
    const part = m[0]
    if (part.startsWith('``')) out.push(h('code', part.slice(2, -2).trim()))
    else if (part.startsWith('`')) out.push(h('code', marked(part.slice(1, -1))))
    // The generator's mark of an agent's fact that differs from the collected value (render.rs `render_agent_facts`,
    // "**conflict:**") is set apart in the warning colour, so a conflict is found by eye in a long table.
    else if (part === '**conflict:**') out.push(h('strong', { class: 'kb-conflict' }, part.slice(2, -2)))
    else if (part.startsWith('**')) out.push(h('strong', inline(part.slice(2, -2))))
    else out.push(h('span', { class: 'redacted' }, part))
    last = m.index + part.length
  }
  if (last < text.length) out.push(text.slice(last))
  return out
}

/** Code that holds a redaction marker shows it as one, too. */
function marked(code: string): (VNode | string)[] {
  return code.split(/(\[REDACTED:[^\]\s]*\])/g).filter(Boolean).map((part) => (part.startsWith('[REDACTED:') ? h('span', { class: 'redacted' }, part) : part))
}

/** The lines of a paragraph or of a list item: two spaces at the end of a line are a line break. */
function withBreaks(lines: string[]): (VNode | string)[] {
  const out: (VNode | string)[] = []
  lines.forEach((line, n) => {
    out.push(...inline(line.trimEnd()))
    if (n < lines.length - 1) out.push(/\s{2,}$/.test(line) ? h('br') : ' ')
  })
  return out
}

export default defineComponent({
  name: 'KbMarkdown',
  props: {
    text: { type: String, required: true },
    /** The heading level of the document's `#` (its sections follow, down to level 6). */
    level: { type: Number, default: 4 },
    /** The accessible name of a table that scrolls sideways. */
    tableLabel: { type: String, required: true },
  },
  setup(props) {
    return () =>
      h(
        'div',
        { class: 'kb-doc' },
        parseBlocks(props.text).map((b) => {
          switch (b.type) {
            case 'heading':
              return h(`h${Math.min(6, props.level + b.depth - 1)}`, { class: `kb-doc-h${Math.min(3, b.depth)}` }, inline(b.text))
            case 'paragraph':
              return h('p', withBreaks(b.lines))
            case 'list':
              return h('ul', b.items.map((item) => h('li', withBreaks(item))))
            case 'rule':
              return h('hr')
            case 'table':
              return h('div', { class: 'kb-table-wrap', tabindex: 0, role: 'region', 'aria-label': props.tableLabel }, [
                h('table', { class: 'kb-table' }, [
                  h('thead', [h('tr', b.head.map((c) => h('th', { scope: 'col' }, inline(c))))]),
                  h('tbody', b.rows.map((row) => h('tr', row.map((c) => h('td', inline(c)))))),
                ]),
              ])
          }
        }),
      )
  },
})
