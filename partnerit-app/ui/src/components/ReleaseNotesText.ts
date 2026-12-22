// The body of a release (job-96h4) as formatted text: the blocks of release-notes.ts turned into elements and text
// nodes, never into HTML. A heading's emoji is shown and hidden from assistive technology, so "✨ New" is read as "New".
// A link is an <a> whose click hands its https address to the person's browser (`open`); its address is in its tooltip. The
// list of commits is a native <details>, folded.
//
// The headings start at level 3: the dialog's title is the level 2.
import { defineComponent, h, withDirectives, type PropType, type VNode } from 'vue'
import { parseNotes, type Block, type Inline } from '../release-notes'
import { vTip } from '../tooltip'

export default defineComponent({
  name: 'ReleaseNotesText',
  props: {
    body: { type: String, required: true },
    /** The words in front of a link's address in its tooltip ("Opens in the browser: <url>"). */
    linkTip: { type: Function as PropType<(url: string) => string>, required: true },
  },
  emits: { open: (url: string) => typeof url === 'string' },
  setup(props, { emit }) {
    const inline = (parts: Inline[]): (VNode | string)[] =>
      parts.map((p) => {
        switch (p.t) {
          case 'text':
            return p.v
          case 'strong':
            return h('strong', inline(p.c))
          case 'code':
            return h('code', p.v)
          case 'link':
            // A real link, so a long address wraps inside the sentence (a button is always a box of its own). The page
            // never follows it: a click, Enter or a middle click hands the https address to the person's browser.
            return withDirectives(
              h(
                'a',
                {
                  href: p.url,
                  class: 'release-link',
                  onClick: (e: MouseEvent) => {
                    e.preventDefault()
                    emit('open', p.url)
                  },
                  onAuxclick: (e: MouseEvent) => e.preventDefault(),
                  onDragstart: (e: DragEvent) => e.preventDefault(),
                },
                p.v,
              ),
              [[vTip, props.linkTip(p.url)]],
            )
        }
      })

    const block = (b: Block, i: number): VNode => {
      switch (b.type) {
        case 'heading':
          return h(b.depth === 3 ? 'h4' : 'h3', { key: i, class: 'release-heading' }, [b.emoji ? h('span', { class: 'release-emoji', 'aria-hidden': 'true' }, b.emoji) : null, ...inline(b.text)])
        case 'paragraph':
          return h('p', { key: i }, inline(b.text))
        case 'list':
          return h(b.ordered ? 'ol' : 'ul', { key: i }, b.items.map((item, n) => h('li', { key: n }, inline(item))))
        case 'details':
          return h('details', { key: i, class: 'release-details', 'data-testid': 'whats-new-commits' }, [h('summary', b.summary || '…'), h('div', { class: 'release-details-body' }, b.blocks.map(block))])
      }
    }

    return () => h('div', { class: 'release-notes', 'data-testid': 'whats-new-notes' }, parseNotes(props.body).map(block))
  },
})
