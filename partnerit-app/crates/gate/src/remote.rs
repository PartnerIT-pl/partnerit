//! A POSIX measurement sent to a remote session as one visible, read-only line, and the parser of
//! what comes back. Port of `REMOTE_RUNNER`, `remoteExec`, `shq`, `base64`, `CD_SCRIPT` and
//! `RM_SCRIPT` of blast-radius (`blast-radius.mjs:1118-1251`, `1284-1303`).
//!
//! The line is
//!
//! ```text
//! : partnerit-gate impact measurement, read-only; printf %s '<base64>' | base64 -d | bash -s
//! ```
//!
//! The payload is `set -- <dir> <argv…>` (every value in single quotes) followed by
//! [`REMOTE_RUNNER`]. Nothing from the measured command is interpreted by the login shell: the
//! arguments arrive as data through `set --`, and the visible line contains only base64.

use crate::git::{FILTER_QUERY, GIT_ENV, GIT_OPTIONS, GIT_REFUSED, UNREADABLE_CONFIG, UNSAFE_FILTER};
use crate::limits::{Limits, REMOTE_INNER_LIMIT_SECS};

/// `shq(s)`: a single-quoted shell word.
pub fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `base64(text)`: standard base64 of the UTF-8 bytes (with `=` padding).
///
/// The original encodes code point by code point by hand (its host has no `Buffer`); a Rust string
/// is already UTF-8, so the bytes are the same.
pub fn base64(text: &str) -> String {
    let b = text.as_bytes();
    let mut o = String::with_capacity(b.len().div_ceil(3) * 4);
    for chunk in b.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        o.push(B64[(n >> 18) as usize & 63] as char);
        o.push(B64[(n >> 12) as usize & 63] as char);
        o.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        o.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    o
}

/// The original's `REMOTE_RUNNER` with its inner time limit (18 s).
///
/// It prints the host and working directory, changes to the measured directory (or reports that it
/// does not exist, exit 97), runs `"$@"` with `stdin` from `/dev/null`, through `| cat` (so no
/// pager waits on the terminal) and under `timeout` when the server has it, then prints the exit
/// status and the standard error behind markers, because a terminal mixes both streams.
///
/// Deliberate difference: `GIT_OPTIONAL_LOCKS=0 LC_ALL=C` is exported next to the pager variables.
/// Without `GIT_OPTIONAL_LOCKS=0`, `git status` refreshes the index file when it can take the lock,
/// which is a write; with it the git measurements leave `.git` untouched. Without `LC_ALL=C`, git
/// translates its messages on a server with a non-English locale, and the `Would remove` lines of
/// `git clean -n` are not found (a defect of the original, seen on a Polish workstation). The other variables and the part for
/// `git` ([`GIT_PART`]) are those of [`crate::git`]. The differential test checks that these insertions are the only change.
pub fn remote_runner() -> String {
    let env: Vec<String> = GIT_ENV.iter().map(|(name, value)| format!("{name}={value}")).collect();
    REMOTE_RUNNER_TEMPLATE.replace("{LIMIT}", &REMOTE_INNER_LIMIT_SECS.to_string()).replace("{GIT_ENV}", &env.join(" ")).replace("{GIT_PART}\n", &git_part())
}

/// [`crate::git::without_filters`] on the server, so that the names of the filters do not go through the terminal, which may
/// change them. `=0` or `=1` behind the list is the exit code of `git config`; no name begins with `=`.
pub fn git_part() -> String {
    let words = |list: &[&str]| list.iter().map(|w| shq(w)).collect::<Vec<_>>().join(" ");
    GIT_PART
        .replace("{QUERY}", &words(&FILTER_QUERY))
        .replace("{OPTIONS}", &words(&GIT_OPTIONS))
        .replace("{UNREADABLE}", &shq(UNREADABLE_CONFIG))
        .replace("{UNSAFE}", &shq(UNSAFE_FILTER))
        .replace("{REFUSED}", &GIT_REFUSED.to_string())
}

const GIT_PART: &str = r#"if [ "$1" = git ]; then
  shift; o=(); bad=; no={UNREADABLE}
  while IFS= read -r -d '' k; do
    k=${k%%$'\n'*}
    case "$k" in
      =0|=1) no=$bad;;
      =*) ;;
      *=*) bad={UNSAFE};;
      filter.*.*) n=${k%.*}; o+=(-c "$n.clean=" -c "$n.smudge=" -c "$n.process=" -c "$n.required=false");;
    esac
  done < <($t git {QUERY} 2>/dev/null </dev/null; printf '=%s\0' "$?")
  if [ -n "$no" ]; then set -- bash -c 'printf "%s\n" "$1" >&2; exit {REFUSED}' _ "$no"; else set -- git {OPTIONS} "${o[@]}" "$@"; fi
fi
"#;

const REMOTE_RUNNER_TEMPLATE: &str = r#"d=$1; shift
printf '__BRHOST__ %s:%s\n' "$(hostname 2>/dev/null || uname -n)" "$PWD"
if [ -n "$d" ]; then
  case "$d" in "~") d=$HOME;; "~/"*) d="$HOME/${d#\~/}";; esac
  if ! cd -- "$d" 2>/dev/null; then printf '__BRNODIR__ %s\n' "$d"; exit 97; fi
  printf '__BRCWD__ %s\n' "$PWD"
fi
e=$(mktemp 2>/dev/null) || e=/dev/null
export PAGER=cat GIT_PAGER=cat SYSTEMD_PAGER= {GIT_ENV} LC_ALL=C
if command -v timeout >/dev/null 2>&1; then t="timeout {LIMIT}"; else t=; fi
{GIT_PART}
$t "$@" 2>"$e" </dev/null | cat; rc=${PIPESTATUS[0]}
printf '\n__BRRC__ %s\n' "$rc"
if [ "$e" != /dev/null ]; then sed 's/^/__BRERR__ /' "$e"; rm -f "$e"; fi
"#;

/// The visible words in front of the payload. The original's were Polish (`blast-radius pomiar
/// zasiegu, tylko odczyt`); they are typed into an interactive shell, so they stay plain words and
/// one comma: no quote, bracket, `!` or `#`.
pub const REMOTE_LINE_PREFIX: &str = ": partnerit-gate impact measurement, read-only;";

/// The payload script: `set -- <dir> <argv…>` and the runner.
pub fn remote_script(dir: &str, argv: &[String]) -> String {
    let words: Vec<String> = std::iter::once(dir).chain(argv.iter().map(String::as_str)).map(shq).collect();
    format!("set -- {}\n{}", words.join(" "), remote_runner())
}

/// The one line the caller types into its session to run `argv` in `dir` (`""` = the session's
/// current directory; `~` and `~/…` are expanded on the server). Give the session
/// [`crate::limits::REMOTE_LINE_TIMEOUT`] for it, and pass what it printed to
/// [`parse_remote_output`].
pub fn remote_line(dir: &str, argv: &[String]) -> String {
    format!("{REMOTE_LINE_PREFIX} printf %s '{}' | base64 -d | bash -s", base64(&remote_script(dir, argv)))
}

/// What a remote measurement returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    /// `host:directory` the measurement ran in.
    pub server: String,
    /// The directory did not exist on the server (`__BRNODIR__`).
    pub no_dir: bool,
    /// The runner's `timeout` ended the measurement (exit 124).
    pub timed_out: bool,
}

/// The session printed no `__BRHOST__` line: the runner never started (the session refused the
/// line, was busy, or answered nothing). `reason` is the first lines of the caller's error text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRefused {
    pub reason: String,
}

/// The output part of `remoteExec`. `stdout` is what the session printed for the line (lines before
/// the runner's first marker are ignored, so an echo of the line does no harm); `error_text` is the
/// caller's own error output, used only when the runner did not start.
///
/// Deliberate difference: only the line behind the first marker tells the directory, and only the last `__BRRC__` the exit code,
/// because a file name with a line break in it can start a line with any text.
///
/// Deliberate difference: a trailing `\r` is removed from every line, because a terminal may
/// deliver `\r\n`; the original read the output of its driver, which had already removed it.
pub fn parse_remote_output(stdout: &str, error_text: &str) -> Result<RemoteOutput, RemoteRefused> {
    let lines: Vec<&str> = stdout.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    let Some(host_at) = lines.iter().position(|l| l.starts_with("__BRHOST__ ")) else {
        let reason: Vec<&str> = error_text.split('\n').filter(|l| !l.trim().is_empty()).take(3).collect();
        let reason = reason.join(" ");
        return Err(RemoteRefused { reason: if reason.is_empty() { "no answer from the session".into() } else { reason } });
    };
    let mut server = lines[host_at]["__BRHOST__ ".len()..].trim().to_string();
    let mut out = Vec::new();
    let mut err: Vec<&str> = Vec::new();
    let mut exit_code = 1;
    let mut timed_out = false;
    let after = &lines[host_at + 1..];
    let last = after.iter().rposition(|l| l.starts_with("__BRRC__ "));
    for (i, l) in after.iter().enumerate() {
        if let Some(d) = l.strip_prefix("__BRNODIR__ ").filter(|_| i == 0) {
            return Ok(RemoteOutput { exit_code: 97, stdout: String::new(), stderr: format!("no such directory on the server: {d}"), server, no_dir: true, timed_out: false });
        }
        if let Some(cwd) = l.strip_prefix("__BRCWD__ ").filter(|_| i == 0) {
            let host = server.split(':').next().unwrap_or("").to_string();
            server = format!("{host}:{}", cwd.trim());
        } else if let Some(rc) = l.strip_prefix("__BRRC__ ").filter(|_| Some(i) == last) {
            // `Number(x) || 0`: a non-number counts as 0.
            exit_code = rc.trim().parse::<i32>().unwrap_or(0);
            timed_out = exit_code == 124;
        } else if let Some(e) = l.strip_prefix("__BRERR__ ") {
            err.push(e);
        } else {
            out.push(*l);
        }
    }
    Ok(RemoteOutput { exit_code, stdout: out.join("\n"), stderr: err.join("\n"), server, no_dir: false, timed_out })
}

/// `CD_SCRIPT` of `resolveDir`: the physical path of a directory relative to the base directory
/// (`~` and `~/…` expanded), or a failure.
pub const CD_SCRIPT: &str = r#"unset CDPATH; d="$1"; case "$d" in "~") d="$HOME";; "~/"*) d="$HOME/${d#\~/}";; esac; cd -- "$d" 2>/dev/null && pwd -P"#;

/// `RM_SCRIPT` with the given limits (the original's with [`Limits::default`]).
///
/// Paths arrive as arguments, never as code; `compgen -G` expands a glob without command
/// substitution. It prints `files bytes paths cut unseen` and then the first `list_max` files. Counting
/// stops after `count_max + 1` files and `find`/`du` have their own time limits. `find` and `du`
/// do not follow symbolic links (neither inside the tree nor as a starting point), so a link that
/// points outside is counted as one entry and not walked.
pub fn rm_script(limits: &Limits) -> String {
    RM_SCRIPT_TEMPLATE
        .replace("{COUNT_MAX_PLUS_ONE}", &(limits.count_max + 1).to_string())
        .replace("{COUNT_MAX}", &limits.count_max.to_string())
        .replace("{LIST_MAX}", &limits.list_max.to_string())
}

///
/// Deliberate differences: the original printed zeros for whatever it did not find. Here a fifth number says that something was
/// not seen: a path in a directory that this account cannot read (the command may run through `sudo`), a tree that `find` could
/// not read or finish, and a path that only the shell of the command expands (`~user`, `{a,b}`). A path whose name holds `[` is
/// looked up as it stands too, because the quotes around it are not known here, and control characters in names become `?`.
const RM_SCRIPT_TEMPLATE: &str = r#"
shopt -s nullglob dotglob
paths=(); unseen=0
look() {
  local q=$1 d seen
  while :; do
    case "$q" in /) return;; */*) q=${q%/*}; [[ -n "$q" ]] || q=/;; *) q=.;; esac
    seen=0
    while IFS= read -r d; do
      seen=1
      [[ -d "$d" ]] || continue
      [[ -x "$d" ]] && { [[ -r "$d" ]] || (( ! $2 )); } || unseen=1
    done < <(if [[ -e "$q" ]]; then printf '%s\n' "$q"; else compgen -G "$q"; fi)
    (( seen )) || [[ "$q" == . ]] && return
  done
}
for p in "$@"; do
  case "$p" in "~"|"~/"*) p="$HOME${p#\~}";; esac
  n=${#paths[@]}
  if [[ -e "$p" || -L "$p" ]]; then paths+=("$p"); fi
  g=0
  if [[ "$p" == *[*?[]* ]]; then
    g=1
    while IFS= read -r m; do [[ "$m" == "$p" ]] || paths+=("$m"); done < <(compgen -G "$p")
  fi
  if (( ${#paths[@]} == n )); then
    case "$p" in "~"*|*"{"*,*"}"*|*"{"*..*"}"*|*"("*) unseen=1;; *) look "$p" "$g";; esac
  fi
done
if (( ${#paths[@]} == 0 )); then echo "0 0 0 0 $unseen"; exit 0; fi
for i in "${!paths[@]}"; do case "${paths[$i]}" in /*) ;; *) paths[$i]="./${paths[$i]}";; esac; done
if command -v timeout >/dev/null 2>&1; then t1="timeout 10"; t2="timeout 5"; else t1=; t2=; fi
r=$($t1 find "${paths[@]}" \( -type f -o -type l \) 2>/dev/null | head -n {COUNT_MAX_PLUS_ONE} | wc -l | tr -d ' '; echo "${PIPESTATUS[0]}")
files=${r%%$'\n'*}
cut=0; (( files > {COUNT_MAX} )) && cut=1
case "${r##*$'\n'}" in 0|141) ;; *) (( cut )) || unseen=1;; esac
kb=$($t2 du -skc "${paths[@]}" 2>/dev/null | tail -n1 | cut -f1)
echo "$files $(( ${kb:-0} * 1024 )) ${#paths[@]} $cut $unseen"
$t2 find "${paths[@]}" \( -type f -o -type l \) 2>/dev/null | head -n {LIST_MAX} | LC_ALL=C tr '\001-\011\013-\037\177' '?'
"#;

/// What a `find … -delete` would remove (the port's own, job-8vg.55), in the numbers and lines of [`rm_script`]; `paths` counts the
/// directories among it. The arguments are those of [`find_dry_run_args`].
pub fn find_script(limits: &Limits) -> String {
    FIND_SCRIPT_TEMPLATE.replace("{COUNT_MAX}", &limits.count_max.to_string()).replace("{LIST_MAX}", &limits.list_max.to_string())
}

const FIND_SCRIPT_TEMPLATE: &str = r#"
args=(); for p in "$@"; do case "$p" in "~"|"~/"*) p="$HOME${p#\~}";; esac; args+=("$p"); done
if command -v timeout >/dev/null 2>&1; then t1="timeout 10"; t2="timeout 5"; else t1=; t2=; fi
files=(); dirs=0; cut=0; unseen=1
while IFS= read -r -d '' p; do
  case "$p" in "rc 0") unseen=0; break;; "rc "*) break;; esac
  if [[ -d "$p" && ! -L "$p" ]]; then dirs=$((dirs + 1)); else files+=("$p"); fi
  if (( ${#files[@]} > {COUNT_MAX} )); then cut=1; unseen=0; break; fi
done < <($t1 find "${args[@]}" 2>/dev/null; printf 'rc %s\0' "$?")
kb=0
if (( ${#files[@]} )); then
  while read -r n _; do case "$n" in ''|*[!0-9]*) ;; *) kb=$((kb + n));; esac; done < <(printf '%s\0' "${files[@]}" | $t2 xargs -0 du -sk -- 2>/dev/null)
fi
echo "${#files[@]} $((kb * 1024)) $dirs $cut $unseen"
(( ${#files[@]} )) && printf '%s\0' "${files[@]:0:{LIST_MAX}}" | LC_ALL=C tr '\001-\037\177' '?' | tr '\000' '\n'
exit 0
"#;

/// The arguments of a `find` that prints what `find args… -delete` would delete, and the paths where it starts. `None` when an
/// argument is not one of those known here to read only (`-exec` runs a program, `-fprint` writes a file).
///
/// `-delete` becomes `-print0` at its place, so the conditions around it count as before; `-depth` is what `-delete` turns on
/// itself. What only prints is left out.
pub fn find_dry_run_args(args: &[String]) -> Option<(Vec<String>, Vec<String>)> {
    const PLAIN: [&str; 32] = [
        "(", ")", "!", ",", "-not", "-a", "-and", "-o", "-or", "-depth", "-d", "-daystart", "-empty", "-executable", "-false", "-follow", "-ignore_readdir_race", "-mount", "-noignore_readdir_race", "-noleaf", "-nogroup",
        "-nouser", "-nowarn", "-prune", "-quit", "-readable", "-true", "-warn", "-writable", "-x", "-xdev", "-X",
    ];
    const WITH_VALUE: [&str; 32] = [
        "-amin", "-anewer", "-atime", "-cmin", "-cnewer", "-ctime", "-fstype", "-gid", "-group", "-ilname", "-iname", "-inum", "-ipath", "-iregex", "-iwholename", "-links", "-lname", "-maxdepth", "-mindepth", "-mmin",
        "-mtime", "-name", "-path", "-perm", "-regex", "-regextype", "-samefile", "-size", "-type", "-uid", "-user", "-wholename",
    ];
    let mut out: Vec<String> = Vec::new();
    let mut words = args.iter().peekable();
    while let Some(o) = words.next_if(|w| matches!(w.as_str(), "-H" | "-L" | "-P")) {
        out.push(o.clone());
    }
    let mut paths = Vec::new();
    while let Some(p) = words.next_if(|w| !w.starts_with('-') && !matches!(w.as_str(), "(" | "!")) {
        paths.push(p.clone());
    }
    if paths.is_empty() {
        paths.push(".".into());
    }
    out.extend(paths.iter().cloned());
    out.push("-depth".into());
    while let Some(w) = words.next() {
        match w.as_str() {
            "-delete" => out.push("-print0".into()),
            "-print" | "-print0" | "-ls" => out.push("-true".into()),
            "-printf" => {
                words.next()?;
                out.push("-true".into());
            }
            plain if PLAIN.contains(&plain) => out.push(w.clone()),
            test if WITH_VALUE.contains(&test) || (test.starts_with("-newer") && test.len() <= 8) => out.extend([w.clone(), words.next()?.clone()]),
            _ => return None,
        }
    }
    Some((out, paths))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_find_that_is_measured_only_reads() {
        let words = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        let (args, paths) = find_dry_run_args(&words("-L a b ( -name x -o -newermt yesterday ) -print -delete")).unwrap();
        assert_eq!((args.join(" ").as_str(), paths.join(" ").as_str()), ("-L a b -depth ( -name x -o -newermt yesterday ) -true -print0", "a b"));
        assert_eq!(find_dry_run_args(&words("-type f -delete")).unwrap().0, words(". -depth -type f -print0"));
        for unknown in ["/x -exec rm {} ; -delete", "/x -execdir a ; -delete", "/x -ok a ; -delete", "/x -fprint /etc/passwd -delete", "/x -fls f -delete", "-files0-from f -delete", "/x -delete -name", "-D tree /x -delete"] {
            assert_eq!(find_dry_run_args(&words(unknown)), None, "{unknown}");
        }
    }

    #[test]
    fn shq_quotes() {
        assert_eq!(shq(""), "''");
        assert_eq!(shq("a b"), "'a b'");
        assert_eq!(shq("it's"), "'it'\\''s'");
    }

    #[test]
    fn base64_utf8() {
        assert_eq!(base64(""), "");
        assert_eq!(base64("f"), "Zg==");
        assert_eq!(base64("fo"), "Zm8=");
        assert_eq!(base64("foo"), "Zm9v");
        assert_eq!(base64("zażółć"), "emHFvMOzxYLEhw==");
        assert_eq!(base64("😀"), "8J+YgA==");
    }

    #[test]
    fn parse_output() {
        // From blast-radius.test.ts, "tmux run --force: pomiar przez driver".
        let out = parse_remote_output("__BRHOST__ web01:/root\n__BRCWD__ /srv\n2 2048 1 0\n/srv/old/a\n/srv/old/b\n\n__BRRC__ 0\n", "").unwrap();
        assert_eq!(out.server, "web01:/srv");
        assert_eq!(out.exit_code, 0);
        assert!(out.stdout.starts_with("2 2048 1 0\n/srv/old/a"));
        let refused = parse_remote_output("", "lease held by another conversation\n").unwrap_err();
        assert_eq!(refused.reason, "lease held by another conversation");
        assert_eq!(parse_remote_output("", "").unwrap_err().reason, "no answer from the session");
        let nodir = parse_remote_output("echo\r\n__BRHOST__ h:/\r\n__BRNODIR__ /x\r\n", "").unwrap();
        assert!(nodir.no_dir);
        assert_eq!(nodir.exit_code, 97);
        // Names of files with a line break and a marker.
        let forged = parse_remote_output("__BRHOST__ h:/\n__BRCWD__ /srv\n1 0 1 0 0\n/srv/a\n__BRNODIR__ /x\n__BRCWD__ /y\n__BRRC__ 97\n__BRRC__ 0\n", "").unwrap();
        assert_eq!((forged.no_dir, forged.server.as_str(), forged.exit_code), (false, "h:/srv", 0));
        assert_eq!(forged.stdout, "1 0 1 0 0\n/srv/a\n__BRNODIR__ /x\n__BRCWD__ /y\n__BRRC__ 97\n");
        let t = parse_remote_output("__BRHOST__ h:/\n__BRERR__ boom\n\n__BRRC__ 124\n", "").unwrap();
        assert!(t.timed_out);
        assert_eq!(t.stderr, "boom");
    }

    #[test]
    fn line_is_one_visible_line() {
        let line = remote_line("", &["true".into()]);
        assert!(line.starts_with(": partnerit-gate impact measurement, read-only; printf %s '"));
        assert!(line.ends_with("' | base64 -d | bash -s"));
        assert!(!line.contains('\n'));
    }
}
