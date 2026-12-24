// Which form of a counted noun goes with a number, for both languages at once: English uses `one` and the same words for
// the others; Polish has 1 sekret, 2 to 4 sekrety (not 12 to 14), 5 and more sekretów. No imports.
export function countForm(n: number): 'one' | 'few' | 'many' {
  if (n === 1) return 'one'
  const last = n % 10
  const teen = n % 100 >= 12 && n % 100 <= 14
  return last >= 2 && last <= 4 && !teen ? 'few' : 'many'
}
