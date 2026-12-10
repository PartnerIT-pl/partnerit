// The question a page asks before an action that ends sessions or cannot be taken back (components/ConfirmDialog.vue).

export interface ConfirmQuestion {
  title: string
  text: string
  /** The words of the button that goes ahead: the action itself ("Revoke the device"), never a bare "OK". */
  confirm: string
  danger?: boolean
}

/** What a page holds of the dialog. */
export interface ConfirmAsker {
  ask(question: ConfirmQuestion): Promise<boolean>
}
