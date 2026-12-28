// Whether the tab that has become the one that is worked in may take the keyboard: not while the keyboard is choosing
// tabs in the strip or writes the name of one, or a dialog, a menu or the approvals have it. With two tabs on screen the keyboard can also be in
// the tab's own panel already (a click on one of its buttons made it the active one): it stays where the person put it.
export function mayTakeKeyboard(panel?: HTMLElement | null): boolean {
  const now = document.activeElement
  return !now?.closest('[role=tablist], [role=menu], .tab-name-field, dialog, [data-testid=approvals-panel]') && !panel?.contains(now)
}
