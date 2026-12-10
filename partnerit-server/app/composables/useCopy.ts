// Copying a value to the clipboard, with the result said in words: next to the button for two seconds, and through the
// polite live region. Where there is no clipboard (an old WebView, a page not served over HTTPS) the value stays in the
// page, selectable by hand, and the words say so.

export function useCopy() {
  const { t } = useI18n()
  const { announce } = useAnnounce()
  const status = ref('')
  let timer: ReturnType<typeof setTimeout> | undefined

  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value)
      status.value = t('copy.done')
    } catch {
      status.value = t('copy.failed')
    }
    announce(status.value)
    clearTimeout(timer)
    timer = setTimeout(() => (status.value = ''), 2000)
  }

  onBeforeUnmount(() => clearTimeout(timer))

  return { status, copy }
}
