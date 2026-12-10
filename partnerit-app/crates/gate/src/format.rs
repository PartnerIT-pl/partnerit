//! Number formatting for the English summary line: `size` and `plural` of blast-radius
//! (`blast-radius.mjs:1305-1312`, `1458-1470`).

/// `size(bytes)`: `512 B`, `1.3 KB`, `11 KB`, `3.1 GB`.
///
/// The original divides a JavaScript number by 1024 and formats it with `toFixed`, which rounds a
/// tie up. Dividing by a power of two is exact, so the same digits come from integer arithmetic
/// with round-half-up; Rust's own `{:.1}` rounds ties to even and would print `1.2 KB` for 1280
/// bytes where the original prints `1.3 KB`.
pub fn size(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    let mut i = 0usize;
    let mut divisor: u128 = 1024;
    while i < UNITS.len() - 1 && u128::from(bytes) >= divisor * 1024 {
        divisor *= 1024;
        i += 1;
    }
    let b = u128::from(bytes);
    if b < 10 * divisor {
        // One decimal: round(b * 10 / divisor), ties up.
        let tenths = (2 * b * 10 + divisor) / (2 * divisor);
        format!("{}.{} {}", tenths / 10, tenths % 10, UNITS[i])
    } else {
        let whole = (2 * b + divisor) / (2 * divisor);
        format!("{whole} {}", UNITS[i])
    }
}

/// English plural: `1 file`, `2 files`, `0 files`. The original's `plural` chooses among the three
/// Polish forms; English has two.
pub fn plural<'a>(n: u64, one: &'a str, many: &'a str) -> &'a str {
    if n == 1 {
        one
    } else {
        many
    }
}

/// `"<n> <noun>"` with the English plural.
pub fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", plural(n, one, many))
}

/// `String(x).slice(0, n)` on characters (the original cuts error texts to 300 or 200 characters).
pub fn cut(text: &str, n: usize) -> String {
    text.chars().take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_matches_to_fixed() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(1023), "1023 B");
        assert_eq!(size(1024), "1.0 KB");
        assert_eq!(size(1280), "1.3 KB"); // 1.25 → toFixed(1) rounds the tie up
        assert_eq!(size(10_240), "10 KB");
        assert_eq!(size(10_752), "11 KB"); // 10.5 → toFixed(0) rounds the tie up
        assert_eq!(size(3 * 1024 * 1024 * 1024 + 100 * 1024 * 1024), "3.1 GB");
        assert_eq!(size(1024 * 1024 - 1), "1024 KB");
        assert_eq!(size(5 * 1024u64.pow(5)), "5120 TB");
    }

    #[test]
    fn plural_forms() {
        assert_eq!(count(1, "file", "files"), "1 file");
        assert_eq!(count(0, "file", "files"), "0 files");
        assert_eq!(count(22, "file", "files"), "22 files");
    }
}
