// What a held call does, by the core's name of it ("ssh send_raw"), which stands in front of a section's title ("ssh run · rm -rf"). The names
// have texts in the catalogues (`approvals.call.*`); scripts/check-window-words.mjs compares them with the Rust sources. No imports.
export const CALLS: ReadonlySet<string> = new Set([
  'ssh run', 'ssh start', 'ssh keys', 'ssh send_raw',
  'console send', 'console keys',
  'rdp exec', 'rdp click', 'rdp type', 'rdp key',
  'vnc click', 'vnc type', 'vnc key',
  'display run', 'display click', 'display type', 'display key',
  'web click', 'web type', 'web select', 'web key', 'web dialog',
])

/** The title with the call in words; what is risky in the command follows as it is. */
export function callTitle(t: (key: string) => string, title: string): string {
  const [call, ...rest] = title.split(' · ')
  return CALLS.has(call) ? [t(`approvals.call.${call.replace(' ', '_')}`), ...rest].join(' · ') : title
}
