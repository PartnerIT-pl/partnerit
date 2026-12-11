// `v-tip`: a short hint on a control, with its keyboard shortcut (ui-components/tooltip, toolbar). The baseline is the
// `title` attribute, which every WebView shows and reads as the description. Where interest invokers, hint popovers
// and anchor positioning all exist, it becomes a `popover="hint"` tied to the control with `interestfor`, so it also
// appears on keyboard focus. The hint element lives in <body>, outside the control, so it never adds to the control's
// text. There is no hand-made hover script. An empty text means no hint: a row that has one only in some states (a
// host that is a clone) binds the directive always and gives it '' otherwise.
import type { Directive } from 'vue'
import { has } from './features'

type WithTip = HTMLElement & { _tip?: HTMLElement }
let next = 0

const enhanced = () => has('interestFor') && has('popoverHint') && has('anchorPositioning')

function clear(el: WithTip): void {
  el.removeAttribute('title')
  if (!el._tip) return
  el._tip.remove()
  el._tip = undefined
  el.style.removeProperty('anchor-name')
  el.removeAttribute('interestfor')
  el.removeAttribute('aria-describedby')
}

function apply(el: WithTip, text: string): void {
  if (!text) return clear(el)
  if (!enhanced()) {
    el.title = text
    return
  }
  let tip = el._tip
  if (!tip) {
    tip = document.createElement('div')
    tip.id = `tip-${++next}`
    tip.className = 'tip'
    tip.setAttribute('popover', 'hint')
    tip.setAttribute('role', 'tooltip')
    document.body.append(tip)
    el._tip = tip
    const name = `--${tip.id}`
    el.style.setProperty('anchor-name', name)
    tip.style.setProperty('position-anchor', name)
    el.setAttribute('interestfor', tip.id)
    el.setAttribute('aria-describedby', tip.id)
  }
  tip.textContent = text
  el.removeAttribute('title')
}

declare module 'vue' {
  export interface GlobalDirectives {
    vTip: Directive<HTMLElement, string>
  }
}

export const vTip: Directive<WithTip, string> = {
  mounted: (el, b) => apply(el, b.value),
  updated: (el, b) => {
    if (b.value !== b.oldValue) apply(el, b.value)
  },
  beforeUnmount: (el) => el._tip?.remove(),
}
