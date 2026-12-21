// The self-tests' way through a row's menu, as a person goes: the "…" button opens it, then the item is pressed.
/** Opens the menu of `row` and presses the item with the test id `item`; fails when the row has no menu or no such item in view. */
export function pressInRowMenu(row: HTMLElement | null, item: string): void {
  const button = row?.querySelector<HTMLButtonElement>('[aria-haspopup=menu]')
  if (!button) throw new Error(`the row has no menu for ${item}`)
  // A person presses only what they see: a row of a closed panel, or behind the list of a narrow window, is an error of the test.
  if (!button.getClientRects().length) throw new Error(`the row with the menu for ${item} is not in view`)
  if (!seen(row!.querySelector<HTMLElement>(`[role=menuitem][data-testid=${item}]`))) button.click()
  const entry = row!.querySelector<HTMLButtonElement>(`[role=menuitem][data-testid=${item}]`)
  if (!entry || !entry.getClientRects().length) throw new Error(`the row's open menu does not show ${item}`)
  entry.click()
}

const seen = (el: HTMLElement | null): el is HTMLElement => Boolean(el?.getClientRects().length)

/** The entries that open a new tab are in the "+" of the top bar (`bar-new`); every other one is in the Menu (`bar-menu`). */
const NEW_TAB = ['new-terminal', 'start-agent', 'connect-entry']
const menuOf = (id: string) => (NEW_TAB.includes(id) ? 'bar-new' : 'bar-menu')

/** The entry `id` of the top bar's Menu, or of its "+" for what opens a new tab, with that menu open as a person opens
 *  it; fails when either is not in view. */
export function toolInMenu(id: string): HTMLButtonElement {
  const menu = menuOf(id)
  const button = document.querySelector<HTMLButtonElement>(`[data-testid=${menu}]`)
  if (!seen(button)) throw new Error(`the top bar shows no ${menu}, so ${id} cannot be reached`)
  if (!seen(document.querySelector<HTMLElement>(`[data-testid=${menu}-items]`))) button.click()
  const entry = document.querySelector<HTMLButtonElement>(`[data-testid=${menu}-items] [data-menu-item][data-testid=${id}]`)
  if (!seen(entry)) throw new Error(`the open ${menu} does not show ${id}`)
  return entry
}

/** Presses the entry `id` of the Menu or of the "+"; the menu closes. */
export function pressTool(id: string): void {
  toolInMenu(id).click()
  if (seen(document.querySelector<HTMLElement>(`[data-testid=${menuOf(id)}-items]`))) throw new Error(`the menu stayed open after ${id}`)
}

/** Closes the tab of a view (Audit, Incidents, Issues, Systems) with its X, as a person does; fails when it is not open. */
export function closeViewTab(view: 'kb' | 'issues' | 'audit' | 'incidents'): void {
  const close = document.querySelector<HTMLElement>(`.tab[data-page=${view}] .tab-close`)
  if (!close) throw new Error(`the view ${view} has no tab`)
  close.click()
}

/** Presses a button that stands beside the menu while something waits; fails when it is not in view. */
export function pressBeside(id: string): void {
  const button = document.querySelector<HTMLButtonElement>(`[data-testid=${id}]`)
  if (!seen(button)) throw new Error(`${id} does not stand beside the menu`)
  button.click()
}
