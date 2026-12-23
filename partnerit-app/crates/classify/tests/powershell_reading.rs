//! The guard (`partnerit_patterns::powershell`) and the classifier read quotes, comments and line ends as PowerShell
//! does (job-etec, job-a3kx), on what they hold and on ordinary commands.

use partnerit_classify::guard::{assess_powershell, assess_powershell_exec, Assessment, Refusal};
use partnerit_classify::powershell::{ps_classify, ps_scan, ps_statements, PsRisk, PsToken};

fn kinds(text: &str) -> Vec<String> {
    ps_classify(text).iter().map(PsRisk::kind).collect()
}

fn refused(text: &str) -> bool {
    matches!(assess_powershell(text, false), Assessment::Refused(Refusal::Destructive(_)))
}

fn held(text: &str) -> bool {
    matches!(assess_powershell(text, false), Assessment::Hold { risks, .. } if !risks.is_empty())
}

/// The words of a text, with their quote.
fn words(text: &str) -> Vec<(String, &'static str)> {
    ps_scan(text).into_iter().filter_map(|t| if let PsToken::Word(w) = t { Some((w.w, w.q.as_str())) } else { None }).collect()
}

#[test]
fn a_typographic_quote_is_a_quote() {
    for (open, close) in [('\u{2018}', '\u{2019}'), ('\u{201A}', '\u{201B}'), ('\u{2019}', '\''), ('\'', '\u{2018}'), ('\u{201C}', '\u{201D}'), ('\u{201E}', '\u{201D}'), ('"', '\u{201C}'), ('\u{201E}', '"')] {
        // The allow list is not released by a string.
        let text = format!("Stop-Service W3SVC, {open} -WhatIf {close}");
        assert!(refused(&text), "{text}");
        assert_eq!(kinds(&text), ["ps-service"], "{text}");
        let text = format!("Remove-Item C:\\fake, {open} -WhatIf {close} -Recurse -Force");
        assert!(refused(&text), "{text}");
        assert_eq!(kinds(&text), ["ps-remove"], "{text}");
        // What follows the string is a command of its own.
        let text = format!("Write-Host {open}a{close}; Remove-Item .\\fake -Recurse -Force");
        assert_eq!(ps_statements(&text).len(), 2, "{text}");
        assert!(held(&text), "{text}");
        // What is inside it is not.
        let text = format!("Write-Host {open}a; b{close}");
        assert_eq!(ps_statements(&text).len(), 1, "{text}");
        assert_eq!(assess_powershell(&text, false), Assessment::Pass, "{text}");
    }
    // The other kind of quote is an ordinary character of the string.
    assert_eq!(words("'a\u{201D}b' \"it\u{2019}s\""), [("a\u{201D}b".into(), "'"), ("it\u{2019}s".into(), "\"")]);
    // A quote written twice is one of the characters of the string.
    assert_eq!(words("'it''s' 'it\u{2019}\u{2019}s' \"a\"\"b\""), [("it's".into(), "'"), ("it\u{2019}s".into(), "'"), ("a\"b".into(), "\"")]);
    // Without a second one PowerShell runs nothing; the text is read as if the character were ordinary, so that what
    // follows is still looked at.
    assert!(held("echo it\u{2019}s; Remove-Item .\\fake -Recurse"));
}

#[test]
fn a_comment_ends_where_powershell_ends_it() {
    for end in ["\r", "\n", "\r\n"] {
        let text = format!("Get-Item y -WhatIf # x{end}Stop-Service W3SVC");
        assert!(refused(&text), "{text:?}");
        assert_eq!(kinds(&text), ["ps-service"], "{text:?}");
        let text = format!("Get-Date # x{end}Remove-Item .\\fake -Recurse");
        assert!(held(&text), "{text:?}");
    }
    // The comment itself is not code, and a quote in it opens nothing.
    assert_eq!(assess_powershell("Get-Date # Remove-Item .\\fake -Recurse", false), Assessment::Pass);
    assert!(held("Get-Date # it's\nRemove-Item .\\fake -Recurse"));
    assert!(held("Get-Date <# it's #>; Remove-Item .\\fake -Recurse"));
    assert!(held("Get-Date <# a\n; b #> ; Remove-Item .\\fake -Recurse"));
    assert_eq!(kinds("Get-Date <# ; Remove-Item .\\fake -Recurse #>"), Vec::<String>::new());
    assert!(refused("Stop-Service W3SVC <# -WhatIf #>"));
    assert!(refused("Stop-Service W3SVC<# -WhatIf #>"));
}

#[test]
fn here_strings_escapes_and_continued_lines() {
    // An apostrophe in a here-string does not turn what follows it into a string.
    let text = "@'\nit's\n'@ | Out-File note.txt; Remove-Item .\\fake -Recurse";
    assert!(held(text));
    // Its lines are text.
    for text in ["git commit -m @'\nGuards: don't pass\nRemove-Item .\\x -Recurse; Get-Date\n'@", "$m = @\"\nit's\r\nRemove-Item .\\x -Recurse\r\n\"@\r\ngit commit -m $m"] {
        assert_eq!(assess_powershell_exec(&format!("{text}; Get-Date"), true), Assessment::Hold { forced: true, risks: vec![] }, "{text}");
    }
    let w = words("git commit -m @'\na 'b'\nc\n'@ -q");
    assert_eq!(w[3], ("a 'b'\nc".into(), "'"));
    assert_eq!(w[4].0, "-q");
    // An escaped quote is not a quote, a backtick at the end of a line continues the command.
    assert!(held("Write-Host it`'s; Remove-Item .\\fake -Recurse"));
    assert!(held("Remove-Item .\\fake `\n  -Recurse"));
    assert!(held("Remove-Item .\\fake `\r\n  -Recurse"));
    assert!(held("Rem`ove-Item .\\fake -Rec`urse"));
}

#[test]
fn typographic_dashes_and_the_next_line_character() {
    for d in ['\u{2013}', '\u{2014}', '\u{2015}'] {
        assert!(refused(&format!("Remove-Item C:\\fake {d}Recurse {d}Force")));
        assert!(held(&format!("Remove-Item .\\fake {d}Recurse")));
        // Only the plain form releases a command.
        assert!(refused(&format!("Stop-Service W3SVC {d}WhatIf")));
    }
    assert!(held("Remove-Item\u{85}.\\fake\u{85}-Recurse"));
}

#[test]
fn text_for_cmd_has_only_its_own_quotes() {
    // `cmd.exe` knows no typographic quote: the second command runs.
    for text in ["cmd /c \"echo it\u{2019}s & rd /s /q C:\\fake\"", "cmd /c 'echo \u{201C} & rd /s /q C:\\fake'"] {
        assert!(refused(text), "{text}");
    }
    // Typed text may land in its window, so the guard holds this too, although PowerShell reads a string.
    assert!(refused("echo \u{201C} & rd /s /q C:\\fake \u{201D}"));
}

#[test]
fn ordinary_commands_pass() {
    for text in [
        "Get-ChildItem C:\\Temp -Recurse",
        "Get-Content 'C:\\Users\\O\u{2019}\u{2019}Neil\\notes.txt'",
        "git commit -m \"it\u{2019}s done\"",
        "git commit -m 'it\u{2019}\u{2019}s done'",
        "git commit -m \"\u{201E}cytat\u{201D}\u{201D} gotowy\"",
        "Write-Host \u{201C}done\u{201D}",
        "npm run build # it's fine",
        "Get-Process | Sort-Object CPU -Descending `\n | Select-Object -First 5",
        "Remove-Item C:\\fake -Recurse -WhatIf",
        "Remove-Item C:\\fake `\n -Recurse `\n -WhatIf",
    ] {
        assert_eq!(assess_powershell(text, false), Assessment::Pass, "{text}");
    }
}
