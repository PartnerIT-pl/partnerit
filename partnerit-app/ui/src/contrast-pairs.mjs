// The colour pairs of the design tokens that the interface uses, with the WCAG 2.2 limit of each: 4.5:1 for text,
// 3:1 for boundaries, icons and focus indicators (non-text contrast). Plain .mjs so that both the page and Node import
// it (types in contrast-pairs.d.mts): scripts/check-contrast.mjs measures the pairs from src/styles/tokens.css, and
// desktop-palette.mjs holds a desktop theme's colours to the same pairs before the window applies them.

export const TEXT = 4.5
export const NON_TEXT = 3

// [foreground role, background role, limit, what it is]
export const PAIRS = [
  ['text', 'bg', TEXT, 'text on the window (top bar, view heads, login)'],
  ['text', 'surface', TEXT, 'text on panels, dialogs, tables and menus'],
  ['text', 'surface-2', TEXT, 'text on the status bar, table details and quiet bands'],
  ['text', 'surface-3', TEXT, 'text on hovered and pressed controls'],
  ['text', 'term-bg', TEXT, 'the selected tab, which joins the terminal'],
  ['text-muted', 'bg', TEXT, 'secondary text on the window'],
  ['text-muted', 'surface', TEXT, 'secondary text on panels'],
  ['text-muted', 'surface-2', TEXT, 'table headers and the status bar'],
  ['text-muted', 'surface-3', TEXT, 'secondary text on hovered controls'],
  ['accent', 'surface-3', TEXT, 'the list of tabs in the strip, when a tab out of view asks'],
  ['text-muted', 'term-bg', TEXT, 'secondary text in the bars of a terminal panel'],
  ['text', 'border', TEXT, 'a menu entry over the shade that says the menu goes on'],
  ['text-muted', 'border', TEXT, 'the keys of such an entry'],
  ['accent', 'bg', TEXT, 'accent text on the window'],
  ['accent', 'surface', TEXT, 'accent text and row toggles on panels and tables'],
  ['accent', 'surface-2', TEXT, 'accent text on quiet bands'],
  ['accent', 'accent-soft', TEXT, 'accent text on its tint'],
  ['on-accent', 'accent-fill', TEXT, 'primary button label'],
  ['surface', 'text', TEXT, 'tooltip text'],
  ['danger', 'bg', TEXT, 'danger text on the window'],
  ['danger', 'surface', TEXT, 'danger text and the danger button'],
  ['danger', 'surface-2', TEXT, 'danger text on the status bar'],
  ['danger', 'term-bg', TEXT, 'danger text in the bars of a terminal panel'],
  ['danger', 'danger-soft', TEXT, 'danger text on its tint'],
  ['warning', 'bg', TEXT, 'warning text on the window'],
  ['warning', 'surface', TEXT, 'warning text on panels'],
  ['warning', 'surface-2', TEXT, 'warning text on the status bar'],
  ['warning', 'term-bg', TEXT, 'warning text in the bars of a terminal panel'],
  ['warning', 'warning-soft', TEXT, 'warning text on its tint'],
  ['success', 'bg', TEXT, 'success text on the window'],
  ['success', 'surface', TEXT, 'success text on panels'],
  ['success', 'surface-2', TEXT, 'success text on the status bar'],
  ['success', 'term-bg', TEXT, 'success text in the bars of a terminal panel'],
  ['success', 'success-soft', TEXT, 'success text on its tint'],
  ['text', 'danger-soft', TEXT, 'text on a danger tint'],
  ['text', 'warning-soft', TEXT, 'text on a warning tint'],
  ['text', 'success-soft', TEXT, 'text on a success tint'],
  ['text', 'accent-soft', TEXT, 'text on an accent tint (the pressed choice)'],
  ['text', 'term-selection', TEXT, 'selected text in the interface'],
  ['term-fg', 'term-bg', TEXT, 'terminal text'],
  ['term-fg', 'term-selection', TEXT, 'selected terminal text'],
  ['term-fg', 'term-match', TEXT, 'terminal text on a match of the search'],
  ['border-strong', 'bg', NON_TEXT, 'control boundary on the window'],
  ['border-strong', 'surface', NON_TEXT, 'control boundary on panels'],
  ['border-strong', 'surface-2', NON_TEXT, 'control boundary on quiet bands'],
  ['text', 'border', NON_TEXT, 'the close mark of a tab while it is pressed'],
  ['focus', 'bg', NON_TEXT, 'focus ring on the window'],
  ['focus', 'surface', NON_TEXT, 'focus ring on panels'],
  ['focus', 'surface-2', NON_TEXT, 'focus ring on quiet bands'],
  ['focus', 'term-bg', NON_TEXT, 'focus ring next to a terminal'],
  ['accent', 'term-bg', NON_TEXT, 'the mark of the selected tab'],
  ['accent-fill', 'surface', NON_TEXT, 'primary button against panels'],
  ['accent-fill', 'bg', NON_TEXT, 'primary button against the window'],
  ['warning', 'bg', NON_TEXT, 'the boundary of a tool that waits for the user'],
  ['warning', 'surface-3', NON_TEXT, 'the duplicate-keys mark of the shown host in the Systems list'],
  ['danger', 'surface', NON_TEXT, 'the mark of a row or card that needs a decision'],
  ['term-cursor', 'term-bg', NON_TEXT, 'terminal cursor'],
]
// The ANSI colours a program writes as text on the terminal's background (black, white and their bright forms are
// used as backgrounds or for dim text, so they are not held to the text limit).
for (const i of [1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14]) PAIRS.push([`term-${i}`, 'term-bg', TEXT, `terminal ANSI colour ${i}`])

/** Relative luminance of a `#rrggbb` colour (WCAG 2.2). */
export const luminance = (hex) => {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4))
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]
}
export const ratio = (a, b) => {
  const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p)
  return (x + 0.05) / (y + 0.05)
}
