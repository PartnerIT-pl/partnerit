// Words for the values the applications upload (states, routes, kinds of record). A value with a catalogue entry is
// shown by its words; any other value is shown as it is, because a new application may send values this server's
// pages do not know yet.

export function useLabel() {
  const { t, te } = useI18n()
  return (group: string, value: string | null | undefined): string => {
    if (value === null || value === undefined || value === '') return ''
    const key = `${group}.${value}`
    return te(key) ? t(key) : value
  }
}
