//! Git calls of a measurement that start no program which the measured repository names (job-59cw).
//!
//! Deliberate difference: the original runs plain `git status` and `git diff`. A repository's own `.git/config` can name programs
//! for them, so such a program ran before the person had decided. A clone does not bring that file, but a copied directory does.
//! Both executors ([`crate::exec::LocalExecutor`] and [`crate::remote::remote_runner`]) add the same to every command whose
//! program is `git`:
//!
//! | What the repository can name | What keeps it from running |
//! |---|---|
//! | `core.fsmonitor` | [`GIT_OPTIONS`]; empty rather than `false`, which git before 2.36 takes for the name of a program |
//! | `filter.<name>.clean`, `.process` | git has no switch for all of them and the names are free, so they are read with `git config` and each is overridden with nothing; a name with `=` cannot be written with `-c`, so then nothing is measured |
//! | hooks (`core.hooksPath`, `hook.<name>.command`) | [`GIT_OPTIONS`]: no hooks directory, and `git diff` does not write the index (it does in spite of `GIT_OPTIONAL_LOCKS=0`), which is the one event with a hook here |
//! | `gpg.program` through `log.showSignature`, the pagers | [`GIT_OPTIONS`] |
//! | the transport of a partial clone (`core.sshCommand`, an `ext::` address, a credential helper) when an object is missing | [`GIT_ENV`]: nothing is fetched |
//! | `diff.external`, `diff.<name>.command`, `.textconv` | the options of the `git diff` in [`crate::measure`] |
//! | the configuration of a submodule | `--ignore-submodules=dirty` there: git starts no process of its own in the submodule |
//!
//! `include` and `includeIf` only bring further settings of these kinds, and `git config` follows them as git does.
//!
//! A file whose filter was left out may be listed as changed although it is not: [`crate::measure`] does not report such a count.

/// The options in front of the subcommand.
pub const GIT_OPTIONS: [&str; 9] =
    ["--no-pager", "-c", "core.fsmonitor=", "-c", "core.hooksPath=/dev/null", "-c", "log.showSignature=false", "-c", "diff.autoRefreshIndex=false"];

/// The variables of every measurement that are for git (the pagers are set for all programs).
pub const GIT_ENV: [(&str, &str); 3] = [("GIT_OPTIONAL_LOCKS", "0"), ("GIT_NO_LAZY_FETCH", "1"), ("GIT_ALLOW_PROTOCOL", "none")];

/// The arguments of `git` that list the settings of the filters, each as `name LF value NUL`. (`--name-only` needs git 2.6.)
pub const FILTER_QUERY: [&str; 5] = ["--no-pager", "config", "-z", "--get-regexp", "^filter\\."];

/// The exit code of an executor that did not run a git command, with the reason in `stderr`.
pub const GIT_REFUSED: i32 = 96;
pub const UNREADABLE_CONFIG: &str = "git is not there or its configuration cannot be read, so git was not run";
pub const UNSAFE_FILTER: &str = "the repository names a content filter that cannot be switched off, so git was not run before the decision";

/// The arguments that switch off the filters in `listed`, the output of [`FILTER_QUERY`] with its exit code (1: there are none).
/// The remote runner has the same in bash.
pub fn without_filters(exit_code: i32, listed: &str) -> Result<Vec<String>, &'static str> {
    if !matches!(exit_code, 0 | 1) {
        return Err(UNREADABLE_CONFIG);
    }
    let mut out = Vec::new();
    for entry in listed.split('\0').filter(|e| !e.is_empty()) {
        let key = entry.split('\n').next().unwrap_or(entry);
        // U+FFFD: bytes that are no UTF-8 were lost, so the name is another one.
        if key.contains(['=', '\u{FFFD}']) {
            return Err(UNSAFE_FILTER);
        }
        let Some((name, _)) = key.rsplit_once('.').filter(|(name, _)| name.contains('.')) else { continue };
        let first = format!("{name}.clean=");
        if out.contains(&first) {
            continue;
        }
        for setting in [first, format!("{name}.smudge="), format!("{name}.process="), format!("{name}.required=false")] {
            out.extend(["-c".to_string(), setting]);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_filter_is_switched_off() {
        let off = without_filters(0, "filter.a b.clean\nx\0filter.a b.process\ny\nfilter.c.clean\0filter.L.x.required\0").unwrap();
        let settings: Vec<&str> = off.iter().map(String::as_str).filter(|a| *a != "-c").collect();
        assert_eq!(settings, ["filter.a b.clean=", "filter.a b.smudge=", "filter.a b.process=", "filter.a b.required=false", "filter.L.x.clean=", "filter.L.x.smudge=", "filter.L.x.process=", "filter.L.x.required=false"]);
        assert_eq!(without_filters(1, "").unwrap(), Vec::<String>::new());
        assert_eq!(without_filters(0, "filter.a=b.clean\nx\0"), Err(UNSAFE_FILTER));
        assert_eq!(without_filters(0, "filter.\u{FFFD}.clean\nx\0"), Err(UNSAFE_FILTER));
        assert_eq!(without_filters(128, ""), Err(UNREADABLE_CONFIG));
    }
}
