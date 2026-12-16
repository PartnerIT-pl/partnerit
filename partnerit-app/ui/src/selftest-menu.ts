// The self-tests' way through a row's menu, as a person goes: the "…" button opens it, then the item is pressed.
/** Opens the menu of `row` and presses the item with the test id `item`; fails when the row has no menu or no such item in view. */
export function pressInRowMenu(row: HTMLElement | null, item: string): void {
  const button = row?.querySelector<HTMLButtonElement>('[aria-haspopup=menu]')
  if (!button) throw new Error(`the row has no menu for ${item}`)
  if (button.getAttribute('aria-expanded') !== 'true') button.click()
  const entry = row!.querySelector<HTMLButtonElement>(`[role=menuitem][data-testid=${item}]`)
  if (!entry || !entry.getClientRects().length) throw new Error(`the row's open menu does not show ${item}`)
  entry.click()
}
