//! The measurement of a held PowerShell command runs before the person decides, so nothing of the agent's command may
//! be code in it (job-8c06). Every value position of every measurement is filled with values that try to leave their
//! quotes; the script must either not exist for that risk or hold the value inside one literal.
//!
//! The literals are read by a reader written for this test after PowerShell's documented quoting rules
//! (about_Quoting_Rules, and `IsSingleQuote`/`IsDoubleQuote` of its tokenizer), not by the scanner of the crates.

use partnerit_classify::powershell::{ps_classify, PsWord, Quote};
use partnerit_gate::powershell::{ps_measure_script, ps_value};
use partnerit_gate::Limits;

/// Marks the agent's text. It is not a command and stands in no fixed part of a script.
const MARK: &str = "FAKEMARK";

fn single(c: char) -> bool {
    matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}')
}

fn double(c: char) -> bool {
    matches!(c, '"' | '\u{201C}' | '\u{201D}' | '\u{201E}')
}

/// The text of `script` outside strings and comments, and whether a string runs something (`$(`) or is not closed.
fn code(script: &str) -> (String, bool) {
    let t: Vec<char> = script.chars().collect();
    let (mut out, mut bad, mut i) = (String::new(), false, 0);
    while i < t.len() {
        let c = t[i];
        if single(c) || double(c) {
            let is: fn(char) -> bool = if single(c) { single } else { double };
            i += 1;
            loop {
                match t.get(i) {
                    None => return (out, true),
                    Some('`') if double(c) => i += 1,
                    Some('$') if double(c) && matches!(t.get(i + 1), Some('(' | '{')) => bad = true,
                    Some(&q) if is(q) && t.get(i + 1).is_some_and(|&n| is(n)) => i += 1,
                    Some(&q) if is(q) => break,
                    _ => {}
                }
                i += 1;
            }
        } else if c == '#' {
            while i + 1 < t.len() && !matches!(t[i + 1], '\n' | '\r') {
                i += 1;
            }
        } else {
            out.push(c);
        }
        i += 1;
    }
    (out, bad)
}

fn hostile() -> Vec<String> {
    let mut v = Vec::new();
    for q in ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}', '"', '\u{201C}', '\u{201D}', '\u{201E}'] {
        v.push(format!("a{q}; {MARK}; {q}b"));
        v.push(format!("a{q}{q}; {MARK}; {q}b"));
        v.push(format!("a'{q}; {MARK}; {q}'b"));
        v.push(format!("{q})\n{MARK}\n({q}"));
    }
    for s in ["`", "`\"", "$(", "${", "@(", "\n", "\r", "\u{85}", "\u{2028}", "\u{2029}", "\0", "\\", "\\\"", "#", "<#", "#>"] {
        v.push(format!("a{s}; {MARK} ;{s}b"));
        v.push(format!("a{s}{MARK})"));
    }
    v
}

/// The value as the agent may write it: bare, and in each kind of quotes (as written, and escaped as PowerShell asks).
fn written(value: &str) -> Vec<String> {
    let mut v = vec![value.to_string()];
    for (o, c) in [('\'', '\''), ('"', '"'), ('\u{2018}', '\u{2019}'), ('\u{201C}', '\u{201D}'), ('\'', '\u{2019}')] {
        v.push(format!("{o}{value}{c}"));
        let doubled: String = value.chars().flat_map(|x| std::iter::repeat_n(x, if (single(o) && single(x)) || (double(o) && double(x)) { 2 } else { 1 })).collect();
        v.push(format!("{o}{doubled}{c}"));
    }
    v
}

#[test]
fn nothing_of_the_command_becomes_code_in_a_measurement() {
    let templates = [
        "Remove-Item {} -Recurse -Force",
        "Remove-Item -LiteralPath {} -Recurse",
        "Remove-Item C:\\ok,{} -Recurse",
        "Remove-Item C:\\ok -Recurse -Filter {}",
        "Get-ChildItem {} | Remove-Item",
        "Get-Item C:\\ok -Filter {} | Remove-Item",
        "{} | Remove-Item",
        "Stop-Service {}",
        "Stop-Service -DisplayName {}",
        "Get-Service {} | Stop-Service",
        "Restart-Computer {}",
        "reg delete HKLM\\Software\\{} /f",
        "reg delete {} /f",
        "reg delete 'HKLM\\Software\\{}' /f",
        "reg delete \u{2018}HKLM\\Software\\{}\u{2019} /f",
        "reg delete HKLM\\Software\\Ok /v {} /f",
        "Remove-ItemProperty -Path HKLM:\\{} -Name x",
        "Remove-ItemProperty -Path HKLM:\\Ok -Name {}",
        "Remove-ADUser {}",
        "Remove-LocalUser {}",
        "Remove-ADGroup -Identity {}",
        "Format-Volume -DriveLetter {}",
        "Clear-Disk -Number {}",
    ];
    let mut scripts = 0;
    for template in templates {
        for value in hostile() {
            for value in written(&value) {
                let command = template.replace("{}", &value);
                let Some(script) = ps_measure_script(&ps_classify(&command), &Limits::default()).script else { continue };
                scripts += 1;
                let (code, runs) = code(&script);
                assert!(!runs, "{command:?}:\n{script}");
                assert!(!code.contains(MARK), "{command:?}:\n{script}");
            }
        }
    }
    assert!(scripts > 500, "only {scripts} scripts were looked at");
}

#[test]
fn doubtful_values_are_not_measured() {
    for c in ['\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}', '\u{201C}', '\u{201D}', '\u{201E}', '\n', '\r', '\0', '\u{85}', '\u{2028}', '\u{2029}', '\u{1B}'] {
        for q in [Quote::Single, Quote::Double, Quote::None] {
            assert_eq!(ps_value(&PsWord { w: format!("a{c}b"), q, unclear: false }), None, "{c:?} {q:?}");
        }
    }
    // An ordinary path with an apostrophe is.
    assert_eq!(ps_value(&PsWord { w: "C:\\it's".into(), q: Quote::Single, unclear: false }).as_deref(), Some("'C:\\it''s'"));
    let plan = ps_measure_script(&ps_classify("Remove-Item 'C:\\fake\u{2019}; Get-Date; \u{2018}' -Recurse"), &Limits::default());
    assert!(!plan.script.unwrap_or_default().contains("Get-Date"));
}

/// The same for the POSIX measurement: the runner that `bash` reads gets each argument exactly as it is.
#[cfg(unix)]
#[test]
fn a_posix_measurement_passes_its_arguments_as_data() {
    let dir = tempfile::tempdir().unwrap();
    let made = dir.path().join("made");
    let touch = format!("touch {}", made.display());
    let values: Vec<String> =
        ["'; X; '", "'\\''; X; '", "\"; X; \"", "$(X)", "`X`", "a\nX\nb", "\\'; X; \\'", "\u{2019}; X; \u{2018}", "&& X", "-n; X", "#\nX"].iter().map(|v| v.replace('X', &touch)).collect();
    let mut argv = vec!["printf".to_string(), "<%s>".into()];
    argv.extend(values.iter().cloned());
    let script = partnerit_gate::remote::remote_script("", &argv);
    let out = std::process::Command::new("bash").args(["-c", &script]).current_dir(dir.path()).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    for v in &values {
        assert!(text.contains(&format!("<{v}>")), "{v:?} in {text}");
    }
    // The directory is an argument too.
    for v in &values {
        std::process::Command::new("bash").args(["-c", &partnerit_gate::remote::remote_script(v, &["true".into()])]).current_dir(dir.path()).output().unwrap();
    }
    assert!(!made.exists(), "an argument ran");
}

/// job-srxt: a string ends at a typographic quote too, so what follows is no part of the path.
#[test]
fn a_string_with_more_behind_it_is_not_measured() {
    let value = |arg: &str| {
        let risks = ps_classify(&format!("Remove-Item -Recurse {arg}"));
        let plan = ps_measure_script(&risks, &Limits::default());
        assert_eq!(plan.parts.len(), 1, "{arg}: still held");
        plan.script
    };
    for q in ['\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'] {
        for arg in [format!("'C:\\x\\it{q}s'"), format!("'C:\\x\\it{q}s"), format!("{q}C:\\x\\it's{q}"), format!("-LiteralPath 'C:\\it{q}s'")] {
            assert_eq!(value(&arg), None, "{arg}");
        }
        // The whole string, a doubled quote in it, and a path that goes on behind a quoted part.
        assert!(value(&format!("{q}C:\\x{q}")).unwrap().contains("'C:\\x'"));
        assert!(value(&format!("'C:\\it{q}{q}s'")).is_none(), "a value with a typographic quote is not measured");
    }
    assert!(value("C:\\'a b'\\c").unwrap().contains("'C:\\a b\\c'"));
    for arg in ["'C:\\x'y", "'C:\\x'\"y\"", "C:\\$x'y'", "\"C:\\it\u{201D}s\"", "-Path:'C:\\x'"] {
        assert_eq!(value(arg), None, "{arg}");
    }
}
