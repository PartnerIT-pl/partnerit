//! The parts of starting a Windows program that are plain text: the command line and the environment block. Kept
//! apart from the ConPTY code so they are tested on every platform.

use std::ffi::OsString;

/// Appends `arg` to `out` quoted the way the Microsoft C runtime (and `CommandLineToArgvW`) splits it back: in
/// double quotes when it is empty or holds a space, a tab or a quote; a quote inside is escaped with a backslash, and
/// backslashes are doubled only where they precede a quote. Programs that parse their command line themselves
/// (`cmd.exe /c`) may read it differently; the argv the client sends is what is quoted.
pub fn quote_arg(arg: &str, out: &mut String) {
    let needs = arg.is_empty() || arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'));
    if !needs {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        if c == '\\' {
            backslashes += 1;
            continue;
        }
        if c == '"' {
            out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
        } else {
            out.extend(std::iter::repeat_n('\\', backslashes));
        }
        backslashes = 0;
        out.push(c);
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
}

/// The whole command line of `argv`.
pub fn command_line(argv: &[String]) -> String {
    let mut s = String::new();
    for (i, a) in argv.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        quote_arg(a, &mut s);
    }
    s
}

/// The environment block of `CreateProcessW` (UTF-16, `CREATE_UNICODE_ENVIRONMENT`): `NAME=value` strings, each
/// ending in NUL, sorted by name without regard to case as Windows expects, the block ending in one more NUL. Names
/// are case-insensitive on Windows, so of two that differ only in case the later one in `env` wins (the core puts a
/// terminal's own variables after its inherited ones). A name that is empty or holds `=` (other than the leading `=`
/// of the per-drive directories such as `=C:`) is dropped, as is anything holding a NUL.
pub fn env_block(env: &[(OsString, OsString)]) -> Vec<u16> {
    let mut vars: Vec<(String, String)> = Vec::new();
    for (k, v) in env {
        let (k, v) = (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned());
        if k.is_empty() || k.chars().skip(1).any(|c| c == '=') || k.contains('\0') || v.contains('\0') {
            continue;
        }
        let upper = k.to_uppercase();
        vars.retain(|(ek, _)| ek.to_uppercase() != upper);
        vars.push((k, v));
    }
    vars.sort_by_key(|(k, _)| k.to_uppercase());
    let mut block: Vec<u16> = Vec::new();
    for (k, v) in &vars {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    if vars.is_empty() {
        // An empty block is two NULs.
        block.push(0);
    }
    block.push(0);
    block
}

/// The value of variable `name` in `env`, by Windows rules (case-insensitive, the last one wins).
pub fn env_get<'a>(env: &'a [(OsString, OsString)], name: &str) -> Option<&'a OsString> {
    env.iter().rev().find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(name)).map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(a: &str) -> String {
        let mut s = String::new();
        quote_arg(a, &mut s);
        s
    }

    #[test]
    fn arguments_are_quoted_for_the_c_runtime() {
        assert_eq!(q("plain"), "plain");
        assert_eq!(q(""), "\"\"");
        assert_eq!(q("two words"), "\"two words\"");
        assert_eq!(q(r"C:\Program Files\x"), r#""C:\Program Files\x""#);
        assert_eq!(q(r"C:\dir\"), r"C:\dir\");
        assert_eq!(q(r"C:\my dir\"), r#""C:\my dir\\""#);
        assert_eq!(q(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(q(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(command_line(&["pwsh.exe".into(), "-NoLogo".into(), "-Command".into(), "Write-Output 'a b'".into()]), "pwsh.exe -NoLogo -Command \"Write-Output 'a b'\"");
    }

    #[test]
    fn the_environment_block_is_sorted_and_case_insensitive() {
        let env: Vec<(OsString, OsString)> = vec![
            ("Path".into(), "C:\\old".into()),
            ("b".into(), "2".into()),
            ("A".into(), "1".into()),
            ("PATH".into(), "C:\\new".into()),
            ("=C:".into(), "C:\\".into()),
            ("bad=name".into(), "x".into()),
            ("".into(), "x".into()),
        ];
        let block = env_block(&env);
        let text = String::from_utf16(&block).unwrap();
        assert_eq!(text, "=C:=C:\\\0A=1\0b=2\0PATH=C:\\new\0\0");
        assert_eq!(env_block(&[]), vec![0, 0]);
        assert_eq!(env_get(&env, "path").map(|v| v.to_string_lossy().into_owned()), Some("C:\\new".into()));
    }
}
