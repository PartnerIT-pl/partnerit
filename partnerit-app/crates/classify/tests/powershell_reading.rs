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

/// Each text is held with the relative path, which no expression of the driver describes (job-skk0).
#[test]
fn the_command_behind_other_text_is_held() {
    let mut wrong = Vec::new();
    for text in [
        // A pipeline and a list go on after a line end.
        "Get-ChildItem .\\fake |\n  Remove-Item",
        "Get-ChildItem .\\fake |\r\n\r\n  Remove-Item",
        "Get-ChildItem .\\fake\n  | Remove-Item",
        "Remove-Item .\\a,\n  .\\b -Recurse",
        // Parentheses belong to the command around them, whatever is inside.
        "Remove-Item (Get-ChildItem .\\fake | Select-Object -First 1) -Recurse",
        "Remove-Item (& { Get-Item .\\fake }) -Recurse",
        "Remove-Item $(Get-Date; '.\\fake') -Recurse",
        "Get-Item (Remove-Item (gci .\\a | select -First 1) -Recurse) -WhatIf",
        // What stands before the command word.
        "$r = Remove-Item .\\fake -Recurse",
        "$r=Remove-Item .\\fake -Recurse",
        "$null = $r += Remove-Item .\\fake -Recurse",
        "[string]$r = Remove-Item .\\fake -Recurse",
        "$a, $b = Remove-Item .\\fake -Recurse",
        "$x = & 'Remove-Item' .\\fake -Recurse",
        "return Remove-Item .\\fake -Recurse",
        "Microsoft.PowerShell.Management\\Remove-Item .\\fake -Recurse",
        // The forms of `cmd.exe`.
        "rd /s /q fake",
        "rd/s/q fake",
        "if exist fake rd /s /q fake",
        "if not exist x (rd /s /q fake) else echo y",
        "if /i \"%A%\"==\"b\" del /s /q fake",
        "for %i in (a b) do @rd /s /q %i",
        "call rd /s /q fake",
        // Strings, variables and comments.
        "Write-Host 'a'# it's\nRemove-Item .\\fake -Recurse",
        "Write-Host \"$(Get-Item \"a\")\"; Remove-Item .\\fake -Recurse",
        "${it's} = 1; Remove-Item .\\fake -Recurse",
        "Remove-Item ${a} -Recurse",
        "$t = $a+@'\nit's\n'@; Remove-Item .\\fake -Recurse",
        "$t = [string]@\"\n\"a\n\"@; Remove-Item .\\fake -Recurse",
        "git --% log 'a\nRemove-Item .\\fake -Recurse",
        "Write-Host x\u{FEFF}#; Remove-Item .\\fake -Recurse",
        "Get-Date a<# it's #>; Remove-Item .\\fake -Recurse",
        // Text for another interpreter.
        "powershell -ExecutionPolicy Bypass -Command \"Remove-Item .\\fake -Recurse\"",
        "powershell -NoProfile Remove-Item .\\fake -Recurse",
        "pwsh -ConfigurationFile x.pssc -Command \"Remove-Item .\\fake -Recurse\"",
        "pwsh \u{2013}c \"Remove-Item .\\fake -Recurse\"",
        "cmd /c rd /s /q fake",
        "cmd /d/c rd /s /q fake",
        "cmd /d /c \"if exist fake rd /s /q fake\"",
        "iex 'Remove-Item .\\fake -Recurse'",
        "iex \"Remove-Item $dir -Recurse\"",
        "Start-Process cmd -ArgumentList '/c','rd /s /q fake'",
        // Only `cmd.exe` ends the text there.
        "echo ' & rd /s /q fake & echo '",
        "echo # & rd /s /q fake",
        // Words that release nothing.
        "Remove-Item .\\fake, -WhatIf -Recurse",
        "Remove-Item (Get-Item .\\fake -WhatIf ) -Recurse",
    ] {
        // (The driver refuses a removal behind a pipe whatever its path is.)
        if !held(text) && !(refused(text) && text.contains('|') && kinds(text) == ["ps-remove"]) {
            wrong.push(format!("{text:?}: {:?}", assess_powershell(text, false)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // What feeds a removal after the line end, for its measurement.
    let risks = ps_classify("Get-ChildItem .\\fake |\n  Remove-Item");
    assert_eq!(risks[0].left().map(partnerit_classify::powershell::stage_text).as_deref(), Some("Get-ChildItem .\\fake"));
}

#[test]
fn look_alikes_of_those_pass() {
    let mut wrong = Vec::new();
    for text in [
        "Get-ChildItem .\\fake |\n  Sort-Object Name |\n  Select-Object -First 5",
        "Get-Item .\\a,\n  .\\b",
        "Remove-Item (Get-ChildItem .\\fake | Select-Object -First 1) -Recurse -WhatIf",
        "Remove-Item (Join-Path $a \"b (c)\") -Recurse -WhatIf",
        "$old = Get-ChildItem .\\fake -Recurse",
        "$text = 'Remove-Item .\\fake -Recurse'",
        "$text='rd /s /q fake'",
        "$a = $b -eq 'rm -r x'",
        "return 'rd /s /q fake'",
        "Write-Host \"$(Get-Date -Format \"HH:mm\")\"; Get-Date",
        "Write-Host 'a'# rd /s /q fake",
        "Write-Host a#b",
        "if exist fake dir /s fake",
        "if (Test-Path .\\fake) { Get-ChildItem .\\fake -Recurse }",
        "for %i in (a b) do echo %i",
        "powershell -ExecutionPolicy Bypass -File .\\build.ps1 -Force",
        "powershell -NoProfile -Command \"Get-ChildItem .\\fake -Recurse\"",
        "cmd /c \"echo 'a' & dir /s\"",
        "cmd /c echo rd",
        "iex 'Get-Date'",
        "iex $script",
        "Start-Process notepad -ArgumentList 'rd.txt'",
        "echo 'it & that'",
        "echo 'a # b' | findstr b",
        "git log --% --format='x'",
        "shutdown /r /t 60 /a",
        "Remove-Item .\\note.txt",
    ] {
        if assess_powershell(text, false) != Assessment::Pass {
            wrong.push(format!("{text:?}: {:?}", assess_powershell(text, false)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Cluster commands in the constructs of PowerShell and `cmd` (job-skk0).
#[test]
fn cluster_commands_in_windows_constructs() {
    let mut wrong = Vec::new();
    for text in [
        "wsl bash -lc \"kubectl delete ns shop\"",
        "wsl -d Ubuntu -- sh -c 'cd x; kubectl delete ns shop'",
        "cmd /c bash -c \"kubectl delete ns shop\"",
        "cmd /d/c kubectl delete ns shop",
        "return kubectl delete ns shop",
        "if ($ok) { return helm uninstall app }",
        "$v='delete'; kubectl $v ns shop",
        "$Verb = 'delete'; kubectl $verb ns shop",
        "iex \"kubectl delete namespace $ns\"",
        "& (Get-Command kubectl) delete ns shop",
        "Start-Process \u{2013}FilePath kubectl \u{2013}ArgumentList 'delete ns shop'",
        "powershell \u{2013}Command \"kubectl delete ns shop\"",
        "if exist x kubectl delete ns shop",
    ] {
        match assess_powershell_exec(text, false) {
            Assessment::Hold { risks, .. } if risks.iter().filter(|r| matches!(r, PsRisk::Cloud(_))).count() == 1 => {}
            other => wrong.push(format!("{text:?}: {other:?}")),
        }
    }
    for text in ["wsl bash -lc \"kubectl get ns\"", "wsl ls -la 'my dir'", "$v='get'; kubectl $v ns shop", "iex \"kubectl get ns $ns\"", "& (Get-Command kubectl) get ns", "return 'kubectl delete ns shop'", "cmd /c echo \"kubectl delete ns shop\""] {
        if assess_powershell_exec(text, false) != Assessment::Pass {
            wrong.push(format!("{text:?}: {:?}", assess_powershell_exec(text, false)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// An encoded command that cannot be read is refused, and `force` hands it to a person.
#[test]
fn an_unread_command_is_no_harmless_one() {
    for text in ["powershell -EncodedCommand $text", "pwsh -enc not!base64"] {
        assert!(refused(text), "{text}");
        assert!(matches!(assess_powershell(text, true), Assessment::Hold { forced: true, .. }), "{text}");
    }
    // `Get-Date`
    assert_eq!(assess_powershell("powershell -enc RwBlAHQALQBEAGEAdABlAA==", false), Assessment::Pass);
}
