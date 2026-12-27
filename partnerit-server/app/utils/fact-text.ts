// The text of a fact's value for the places that compare or parse it. The server stores a value as text, a number, yes or no, or a
// list of texts; anything else would make `String()` throw in a page, so such a value reads as no text.
export function factText(value: unknown): string {
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  if (Array.isArray(value)) return value.filter((v) => typeof v === 'string').join(',')
  return ''
}

/** Whether a person emptied this field of a way in: the fact is an empty text, which no other writer may record (`isCleared` in
 *  server/lib/models/access.ts). */
export const isClearedAccess = (key: string, value: unknown): boolean => value === '' && key.startsWith('access.')

/** Whether the value has a shape the server stores, or is none. The pages show any other as it is (components/FactValue.vue). */
export const isFactValue = (value: unknown): boolean =>
  value === null || value === undefined || ['string', 'number', 'boolean'].includes(typeof value) || (Array.isArray(value) && value.every((v) => typeof v === 'string'))
