export const TEXT: number
export const NON_TEXT: number
/** [foreground role, background role, limit, what it is] */
export const PAIRS: [string, string, number, string][]
export function luminance(hex: string): number
export function ratio(a: string, b: string): number
