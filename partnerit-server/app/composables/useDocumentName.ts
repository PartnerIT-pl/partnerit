// What a document of the knowledge base is, in words, from its identifier (`system:<id>`, `host:<id>`, `area:<name>`):
// "Description of the system: Billing". The name of a system or of a host comes from the registry of systems; without
// one the words stand alone, and the page shows the identifier where identifiers belong. An area is named by its own
// identifier. An identifier of another shape is returned as it is.

export function useDocumentName() {
  const { t } = useI18n()
  const { hostName, systemName, targetKind } = useDirectory()

  return (id: string): string => {
    const subject = documentSubject(id)
    if (subject.kind === 'other') return id
    const name = subject.kind === 'system' ? systemName(subject.id) : subject.kind === 'host' ? hostName(subject.id) : subject.id
    const what = t(`knowledge.documentOf.${subject.kind === 'host' ? (targetKind(subject.id) ?? 'host') : subject.kind}`)
    return name ? `${what}: ${name}` : what
  }
}
