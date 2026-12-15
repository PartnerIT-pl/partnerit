//! How an agent CLI's program is started, and the text helpers of the Windows launch (job-213, design
//! `docs/design/agents-windows.md`).
//!
//! On Linux and macOS the program is started as it is found. On Windows an npm-installed CLI is a batch launcher
//! (`claude.cmd`, `copilot.cmd`, `codex.cmd`, `pi.cmd`, written by npm's `cmd-shim`). A batch file only runs through
//! `cmd.exe`, which parses the whole command line again: `&`, `|`, `%`, `^` and quotes in an argument change the command,
//! and a line break ends it (a Codex launch passes its multi-line instructions as an argument). So the launch never
//! starts a batch file: [`launcher`] reads the launcher and starts what it would start, Node.js with the CLI's script, or
//! the native program it names, with the arguments passed as they are. A batch file of another shape is refused with the
//! reason, rather than passed to `cmd.exe`.
//!
//! The text functions here are pure and compiled on every system, so their tests run on Linux too.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

/// What an npm batch launcher starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShimTarget {
    /// A JavaScript entry point, run by Node.js: `node` is the `node.exe` next to the launcher when the launcher prefers
    /// one (npm's `IF EXIST "%dp0%\node.exe"`), else `None`, meaning the `node` of the search path.
    Node { node: Option<PathBuf>, script: PathBuf },
    /// A native program the launcher runs directly.
    Exe(PathBuf),
}

/// Reads a batch launcher of a Node.js CLI (`text`, found in `shim_dir`; `local_app_data` is `%LOCALAPPDATA%`). Two
/// shapes are known:
/// - npm's `cmd-shim` (`copilot.cmd`, `codex.cmd`, …): the last line that passes the arguments on (`%*`) has the
///   double-quoted words `"%_prog%"` (the interpreter, set earlier by `SET "_prog=…"`) and the target `"%dp0%\…"`
///   (`%dp0%` is the launcher's directory); a launcher of a native program has only the target, an `.exe`;
/// - the launcher of Pi's official Windows installer (`pi.dev/install.ps1`): `"%node%" "%~dp0pi-launcher.js" %*`, with
///   `SET "node=node"` and `IF EXIST "%LOCALAPPDATA%\pi-node\current\node.exe" SET "node=…"`.
///
/// `None` for anything else: an interpreter other than Node.js, a target outside the launcher's directory, a launcher
/// of another tool.
pub fn npm_shim_target(text: &str, shim_dir: &Path, local_app_data: Option<&Path>) -> Option<ShimTarget> {
    let line = text.lines().rev().find(|l| l.contains("%*"))?;
    let words = quoted_words(line);
    let under = |base: &Path, rest: &str| -> Option<PathBuf> {
        let rest = rest.trim_start_matches(['\\', '/']);
        if rest.is_empty() || rest.contains('%') || rest.split(['\\', '/']).any(|c| c == "..") {
            return None;
        }
        Some(rest.split(['\\', '/']).filter(|c| !c.is_empty()).fold(base.to_path_buf(), |p, c| p.join(c)))
    };
    let resolve = |w: &str| -> Option<PathBuf> {
        if let Some(rest) = w.strip_prefix("%dp0%").or_else(|| w.strip_prefix("%~dp0")) {
            return under(shim_dir, rest);
        }
        under(local_app_data?, w.strip_prefix("%LOCALAPPDATA%")?)
    };
    let in_dir = |w: &&String| w.starts_with("%dp0%") || w.starts_with("%~dp0");
    let interpreter = words.iter().position(|w| w == "%_prog%" || w == "%node%");
    let target = words.iter().skip(interpreter.map_or(0, |i| i + 1)).find(in_dir).and_then(|w| resolve(w))?;
    let Some(i) = interpreter else {
        return target.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")).then_some(ShimTarget::Exe(target));
    };
    // The interpreter's values: a path (preferred when it exists: `%dp0%\node.exe`, Pi's own Node.js) and `node`.
    let set = format!("SET \"{}=", words[i].trim_matches('%'));
    let mut preferred = None;
    let mut fallback = None;
    for l in text.lines() {
        let Some(v) = l.find(&set).map(|at| &l[at + set.len()..]).and_then(|v| v.split('"').next()) else { continue };
        if v.starts_with('%') {
            preferred = Some(v.to_string());
        } else {
            fallback = Some(v.to_string());
        }
    }
    let is_node = |v: &str| {
        let name = v.rsplit(['\\', '/']).next().unwrap_or(v).to_ascii_lowercase();
        name == "node" || name == "node.exe"
    };
    if !fallback.as_deref().is_some_and(is_node) || preferred.as_deref().is_some_and(|l| !is_node(l)) {
        return None;
    }
    // A preferred Node.js that cannot be resolved (`%LOCALAPPDATA%` unknown) is skipped, as when it does not exist.
    Some(ShimTarget::Node { node: preferred.as_deref().and_then(resolve), script: target })
}

/// The double-quoted words of a batch line, without the quotes.
fn quoted_words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else { break };
        out.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    out
}

/// Whether `p` is a batch file (`.cmd` or `.bat`, any letter case).
pub fn is_batch(p: &Path) -> bool {
    p.extension().and_then(OsStr::to_str).is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
}

/// The refusal of a batch launcher that is not npm's (English, shown to the user).
fn unreadable_batch(p: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "{} is a batch launcher of a shape PartnerIT does not know, and a batch file runs only through cmd.exe, which would \
             read the launch's arguments again (& | % ^ and line breaks), so the launch was refused. Install the CLI with its \
             official installer or with npm, so that the program found is a native .exe or npm's own launcher",
            p.display()
        ),
    )
}

/// The program to start for the CLI program `program` and the arguments that go before the launch's own. On Linux and
/// macOS, and on Windows for anything that is not a batch file, the program is started as it is. On Windows an npm
/// batch launcher is replaced by what it starts ([`batch_launcher`]).
pub fn launcher(program: &Path, path: Option<&OsStr>) -> io::Result<(PathBuf, Vec<String>)> {
    if cfg!(windows) && is_batch(program) {
        return batch_launcher(program, path);
    }
    Ok((program.to_path_buf(), Vec::new()))
}

/// What the batch launcher `program` starts ([`npm_shim_target`]): the native program it names, or Node.js and the
/// script. Node.js comes from next to the launcher or from `path` (the core's search path). Another batch file is
/// refused.
pub fn batch_launcher(program: &Path, path: Option<&OsStr>) -> io::Result<(PathBuf, Vec<String>)> {
    let text = std::fs::read(program).map_err(|e| io::Error::new(e.kind(), format!("the launcher {} could not be read: {e}", program.display())))?;
    let text = String::from_utf8_lossy(&text);
    let dir = program.parent().unwrap_or(Path::new("."));
    match npm_shim_target(&text, dir, std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()).map(PathBuf::from).as_deref()) {
        Some(ShimTarget::Exe(p)) => Ok((p, Vec::new())),
        Some(ShimTarget::Node { node, script }) => {
            let node = node.filter(|n| n.is_file()).or_else(|| crate::cli_state::find_program("node", path)).filter(|n| !is_batch(n));
            let Some(node) = node else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{} is npm's launcher of a Node.js program, and Node.js (node.exe) is not on the core's search path", program.display()),
                ));
            };
            Ok((node, vec![script.to_string_lossy().into_owned()]))
        }
        None => Err(unreadable_batch(program)),
    }
}

/// A [`std::process::Command`] for the CLI program `program` ([`launcher`] with the core's own search path); when the
/// launcher cannot be read the command names the program itself, so its spawn fails with the system's reason.
///
/// The command is for the probes that read a CLI's state (no terminal): on Windows it never gets a console window of
/// its own (CREATE_NO_WINDOW), whatever console the core has.
pub fn command(program: &Path) -> std::process::Command {
    #[allow(unused_mut)]
    let mut c = match launcher(program, std::env::var_os("PATH").as_deref()) {
        Ok((exe, prefix)) => {
            let mut c = std::process::Command::new(exe);
            c.args(prefix);
            c
        }
        Err(_) => std::process::Command::new(program),
    };
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000);
    c
}

/// A PowerShell single-quoted string: nothing inside is expanded, and a `'` is doubled. Single quotes are the only
/// characters PowerShell treats specially inside one (it also takes the typographic quotes U+2018 to U+201B as single
/// quotes, so those are doubled too).
pub fn ps_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// A path without Windows' extended-length prefix: `\\?\C:\x` is `C:\x`, `\\?\UNC\server\share` is
/// `\\server\share` (`std::fs::canonicalize` returns the prefixed form on Windows, which `cmd.exe`, Node.js and many CLIs
/// do not accept as a working directory or a file name). Paths without the prefix are returned as they are; on Linux
/// and macOS no path has it.
pub fn plain_path(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.len() >= 2 && rest.as_bytes()[1] == b':' && rest.as_bytes()[0].is_ascii_alphabetic() => PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}

/// `std::fs::canonicalize` without the extended-length prefix ([`plain_path`]).
pub fn canonical(p: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(p).map(|c| plain_path(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE_SHIM: &str = "@ECHO off\r\nGOTO start\r\n:find_dp0\r\nSET dp0=%~dp0\r\nEXIT /b\r\n:start\r\nSETLOCAL\r\nCALL :find_dp0\r\n\r\nIF EXIST \"%dp0%\\node.exe\" (\r\n  SET \"_prog=%dp0%\\node.exe\"\r\n) ELSE (\r\n  SET \"_prog=node\"\r\n  SET PATHEXT=%PATHEXT:;.JS;=;%\r\n)\r\n\r\nendLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\"  \"%dp0%\\node_modules\\@openai\\codex\\bin\\codex.js\" %*\r\n";
    const EXE_SHIM: &str = "@ECHO off\r\nGOTO start\r\n:find_dp0\r\nSET dp0=%~dp0\r\nEXIT /b\r\n:start\r\nSETLOCAL\r\nCALL :find_dp0\r\n\"%dp0%\\node_modules\\opencode-windows-x64\\bin\\opencode.exe\"   %*\r\n";

    #[test]
    fn an_npm_launcher_of_a_node_script_names_node_and_the_script() {
        let dir = Path::new("/npm");
        assert_eq!(
            npm_shim_target(NODE_SHIM, dir, None),
            Some(ShimTarget::Node { node: Some(dir.join("node.exe")), script: dir.join("node_modules").join("@openai").join("codex").join("bin").join("codex.js") })
        );
    }

    #[test]
    fn an_npm_launcher_of_a_native_program_names_the_program() {
        let dir = Path::new("/npm");
        assert_eq!(npm_shim_target(EXE_SHIM, dir, None), Some(ShimTarget::Exe(dir.join("node_modules").join("opencode-windows-x64").join("bin").join("opencode.exe"))));
    }

    /// The `pi.cmd` that Pi's official Windows installer writes (`pi.dev/install.ps1`, with its own Node.js).
    const PI_INSTALLER: &str = "@ECHO off\r\nSETLOCAL\r\nSET \"node=node\"\r\nIF EXIST \"%LOCALAPPDATA%\\pi-node\\current\\node.exe\" SET \"node=%LOCALAPPDATA%\\pi-node\\current\\node.exe\"\r\n\"%node%\" \"%~dp0pi-launcher.js\" %*\r\nSET \"pi_exit_code=%ERRORLEVEL%\"\r\nIF \"%pi_exit_code%\"==\"9009\" (\r\n  IF \"%node%\"==\"node\" (\r\n    \"%SystemRoot%\\System32\\where.exe\" /Q node\r\n    IF ERRORLEVEL 1 GOTO node_missing\r\n  ) ELSE IF NOT EXIST \"%node%\" GOTO node_missing\r\n)\r\nEXIT /B %pi_exit_code%\r\n:node_missing\r\nECHO Pi could not find Node.js. 1>&2\r\nEXIT /B %pi_exit_code%\r\n";

    #[test]
    fn the_pi_installers_launcher_names_its_node_and_the_launcher_script() {
        let dir = Path::new("/u/.pi/agent/bin");
        let lad = Path::new("/u/AppData/Local");
        assert_eq!(
            npm_shim_target(PI_INSTALLER, dir, Some(lad)),
            Some(ShimTarget::Node { node: Some(lad.join("pi-node").join("current").join("node.exe")), script: dir.join("pi-launcher.js") })
        );
        // Without %LOCALAPPDATA%, the node of the search path.
        assert_eq!(npm_shim_target(PI_INSTALLER, dir, None), Some(ShimTarget::Node { node: None, script: dir.join("pi-launcher.js") }));
        // The installer's variant without its own Node.js.
        let plain = PI_INSTALLER.lines().filter(|l| !l.starts_with("IF EXIST")).collect::<Vec<_>>().join("\r\n");
        assert_eq!(npm_shim_target(&plain, dir, Some(lad)), Some(ShimTarget::Node { node: None, script: dir.join("pi-launcher.js") }));
        assert_eq!(npm_shim_target(&PI_INSTALLER.replace("SET \"node=node\"", "SET \"node=python\""), dir, Some(lad)), None);
    }

    #[test]
    fn other_batch_files_are_not_read_as_npm_launchers() {
        let dir = Path::new("/npm");
        for text in [
            "@echo off\r\nclaude-real.exe %*\r\n",
            // Another interpreter.
            &NODE_SHIM.replace("SET \"_prog=node\"", "SET \"_prog=bash\"").replace("node.exe", "bash.exe"),
            // A target outside the launcher's directory.
            &NODE_SHIM.replace("%dp0%\\node_modules\\@openai", "%dp0%\\..\\elsewhere"),
            &NODE_SHIM.replace("\"%dp0%\\node_modules\\@openai\\codex\\bin\\codex.js\"", "\"C:\\x\\codex.js\""),
            // A native target that is not an .exe.
            &EXE_SHIM.replace("opencode.exe", "opencode.ps1"),
            "",
        ] {
            assert_eq!(npm_shim_target(text, dir, None), None, "{text:?}");
        }
    }

    #[test]
    fn a_program_that_is_not_a_batch_file_is_started_as_it_is() {
        let (exe, prefix) = launcher(Path::new("/usr/bin/claude"), None).unwrap();
        assert_eq!(exe, Path::new("/usr/bin/claude"));
        assert!(prefix.is_empty());
        assert!(is_batch(Path::new("x/codex.CMD")) && is_batch(Path::new("pi.bat")) && !is_batch(Path::new("claude.exe")));
    }

    #[test]
    fn a_batch_launcher_is_replaced_by_what_it_starts() {
        let dir = tempfile::tempdir().unwrap();
        let shim = dir.path().join("codex.cmd");
        std::fs::write(&shim, NODE_SHIM).unwrap();
        std::fs::write(dir.path().join("node.exe"), "").unwrap();
        let (exe, prefix) = batch_launcher(&shim, None).unwrap();
        assert_eq!(exe, dir.path().join("node.exe"));
        assert_eq!(prefix, [dir.path().join("node_modules").join("@openai").join("codex").join("bin").join("codex.js").to_string_lossy().into_owned()]);
        // Without a node.exe beside it or on the search path the launch is refused with the reason.
        std::fs::remove_file(dir.path().join("node.exe")).unwrap();
        let e = batch_launcher(&shim, Some(OsStr::new(""))).unwrap_err().to_string();
        assert!(e.contains("Node.js"), "{e}");
        std::fs::write(&shim, "@echo off\r\nreal.exe %*\r\n").unwrap();
        let e = batch_launcher(&shim, None).unwrap_err().to_string();
        assert!(e.contains("cmd.exe") && e.contains("refused"), "{e}");
    }

    #[test]
    fn powershell_quoting() {
        assert_eq!(ps_quote(r"C:\Program Files\PartnerIT\partnerit-core.exe"), r"'C:\Program Files\PartnerIT\partnerit-core.exe'");
        assert_eq!(ps_quote("it's"), "'it''s'");
        assert_eq!(ps_quote("$env:X `n \"q\""), "'$env:X `n \"q\"'");
        assert_eq!(ps_quote("a\u{2019}b"), "'a\u{2019}\u{2019}b'");
        assert_eq!(ps_quote(""), "''");
    }

    #[test]
    fn extended_length_prefixes_are_removed() {
        assert_eq!(plain_path(Path::new(r"\\?\C:\Users\User\work")), PathBuf::from(r"C:\Users\User\work"));
        assert_eq!(plain_path(Path::new(r"\\?\UNC\srv\share\x")), PathBuf::from(r"\\srv\share\x"));
        // A device path or a volume GUID path keeps its prefix; there is no plain form.
        assert_eq!(plain_path(Path::new(r"\\?\Volume{0}\x")), PathBuf::from(r"\\?\Volume{0}\x"));
        assert_eq!(plain_path(Path::new("/home/u/work")), PathBuf::from("/home/u/work"));
    }
}
