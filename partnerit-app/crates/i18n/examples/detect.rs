//! Prints the locale the operating system reports, resolved to `en` or `pl`.
//! Run: `LANG=pl_PL.UTF-8 cargo run -p partnerit-i18n --example detect`.

fn main() {
    println!("{}", partnerit_i18n::detect().as_tag());
}
