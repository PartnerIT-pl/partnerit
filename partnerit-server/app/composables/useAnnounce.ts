// Messages for a screen reader. The signed-in layout holds one polite and one assertive live region; a view writes the
// result of a filter, of a page change or of an action here instead of adding live regions of its own. Loading is not
// announced: only its result is.

export function useAnnounce() {
  const polite = useState('announce-polite', () => '')
  const assertive = useState('announce-assertive', () => '')

  /** The same text twice in a row is not read again unless it changes: a trailing no-break space makes it differ. */
  const again = (previous: string, text: string) => (previous === text ? `${text} ` : text)

  return {
    polite,
    assertive,
    announce: (text: string) => {
      polite.value = again(polite.value, text)
    },
    alert: (text: string) => {
      assertive.value = again(assertive.value, text)
    },
  }
}
