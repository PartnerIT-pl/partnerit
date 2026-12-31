// Whether the page may move something by script (`Element.animate`). The stylesheet asks the same with
// `prefers-reduced-motion`; a WebView without the function shows the result at once, as everybody who asked for less motion.
export const moves = (): boolean => !window.matchMedia('(prefers-reduced-motion: reduce)').matches && typeof Element.prototype.animate === 'function'
