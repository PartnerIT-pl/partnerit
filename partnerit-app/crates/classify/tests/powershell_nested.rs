//! `-WhatIf` releases its own command only, not one nested in it (job-bkt4), and a text that may be typed into a window is
//! also read line by line, as a program that knows no PowerShell string would get it.

use partnerit_classify::guard::{assess_powershell, assess_powershell_exec, Assessment, Refusal};
use partnerit_classify::powershell::{ps_classify, PsRisk};

fn refused(text: &str) -> bool {
    matches!(assess_powershell(text, false), Assessment::Refused(Refusal::Destructive(_)))
}

fn labels(text: &str) -> Vec<String> {
    ps_classify(text).iter().map(PsRisk::label).collect()
}

#[test]
fn an_outer_what_if_does_not_release_a_nested_command() {
    for text in [
        "Get-Item (Stop-Service x) -WhatIf",
        "Get-Item -WhatIf (Stop-Service x)",
        "Get-Item $(Stop-Service x) -WhatIf",
        "Get-Item @(Stop-Service x) -WhatIf",
        "Get-Item ((Stop-Service x)) -WhatIf",
        "Get-Item (Get-Date; Stop-Service x) -WhatIf",
        "Get-Item (Get-Date | Stop-Service) -WhatIf",
        "Get-Item (& { Stop-Service x }) -WhatIf",
        "Get-Item (Get-Item (Stop-Service x) -WhatIf) -WhatIf",
        "Get-Item (Get-Item ')'; Stop-Service x) -WhatIf",
        "Get-Item \"$(Stop-Service x)\" -WhatIf",
        "Get-Item \"a $(Get-Item \"$(Stop-Service x)\") b\" -WhatIf",
        "Get-Item \"$(Stop-Service \"x\")\" -WhatIf",
        "Get-Item @\"\n$(Stop-Service x)\n\"@ -WhatIf",
        "gci | ForEach-Object { Stop-Service x } -WhatIf",
        "gci | ForEach-Object { Get-Item (Stop-Service x) -WhatIf }",
        "shutdown (Stop-Service x) /a",
        "Get-Item (Stop-Service x -WhatIf:$false) -WhatIf",
    ] {
        assert!(refused(text), "{text}");
        assert_eq!(ps_classify(text).iter().map(PsRisk::kind).collect::<Vec<_>>(), ["ps-service"], "{text}");
        // As when the person decides about a forced one.
        assert!(matches!(assess_powershell(text, true), Assessment::Hold { risks, .. } if risks.len() == 1), "{text}");
    }
    assert!(refused("Get-Item (Remove-Item C:\\fake -Recurse) -WhatIf"));
    assert!(refused("cmd /c \"x\" (reg delete HKCU\\Fake) -WhatIf"));
    // Held like the bare command, which the driver's rules do not refuse either.
    for text in ["Get-Item (Remove-Item .\\fake -Recurse) -WhatIf", "(Remove-Item .\\fake -Recurse) -WhatIf", "Get-Item (Remove-Item .\\fake -Recurse)"] {
        assert_eq!(labels(text), ["remove-item -Recurse/-Force"], "{text}");
        assert!(matches!(assess_powershell(text, false), Assessment::Hold { .. }), "{text}");
    }
}

/// The words after `-Command` and `/c` are a text of their own, where a separator that was escaped or quoted counts.
#[test]
fn a_what_if_in_the_text_for_another_shell_releases_its_own_command_only() {
    for text in ["powershell -Command Get-Date -WhatIf `; Stop-Service x", "powershell -Command Get-Date -WhatIf ';' Stop-Service x", "cmd /c echo -WhatIf `& shutdown /r", "pwsh -c Get-Item `(Stop-Service x`) -WhatIf"] {
        assert!(refused(text), "{text}");
    }
    for text in ["powershell -Command Stop-Service x -WhatIf", "powershell -Command Get-Date `; Stop-Service x -WhatIf"] {
        assert_eq!(assess_powershell(text, false), Assessment::Pass, "{text}");
    }
}

#[test]
fn a_command_keeps_its_own_what_if() {
    for text in [
        "Remove-Item (Get-Item x) -Recurse -WhatIf",
        "Remove-Item (Get-Item C:\\fake) -Recurse -Force -WhatIf",
        "Remove-Item \"$(Get-Location)\\fake\" -Recurse -WhatIf",
        "Stop-Service (Get-Content list.txt) -WhatIf",
        "Stop-Service @('a', 'b') -WhatIf",
        "Get-Item (Stop-Service x -WhatIf) -WhatIf",
        "Get-Item '(Stop-Service x)' -WhatIf",
        "Get-Item \"`$(Stop-Service x)\" -WhatIf",
        "Get-Item x -WhatIf # (Stop-Service x)",
        "Remove-Item `\n  (Get-Item x) `\n  -Recurse `\n  -WhatIf",
        "shutdown /a",
    ] {
        assert_eq!(assess_powershell(text, false), Assessment::Pass, "{text}");
    }
}

/// A text with more nesting than is read releases nothing.
#[test]
fn a_very_long_nesting_is_not_released() {
    let deep = |inner: &str| format!("{}{inner}{} -WhatIf", "(".repeat(3000), ")".repeat(3000));
    assert!(refused(&deep("Stop-Service x")));
    assert!(refused(&format!("Get-Item {} ; Stop-Service x -WhatIf", "\"$(".repeat(3000))));
    assert_eq!(assess_powershell(&deep("Get-Date"), false), Assessment::Pass);
}

/// `exec` hands the text to PowerShell; anything else may be a window of another program.
#[test]
fn a_text_that_may_be_typed_is_also_read_line_by_line() {
    let exec = |t: &str| assess_powershell_exec(t, false);
    let typed = |t: &str| assess_powershell(t, false);
    for text in [
        "@'\nit's\nrd /s /q build\nRemove-Item build -Recurse\n'@ | Set-Content fake.ps1",
        "'\nRemove-Item build -Recurse\n' | Set-Content fake.ps1",
        "\"\nRemove-Item build -Recurse\n\" | Set-Content fake.ps1",
        "Set-Content fake.sh @'\nhelm uninstall fake\n'@",
    ] {
        assert_eq!(exec(text), Assessment::Pass, "{text}");
        assert_ne!(typed(text), Assessment::Pass, "{text}");
    }
    assert_ne!(typed("@'\n@'\nrd /s /q C:\\fake\n'@"), Assessment::Pass);
    assert_ne!(typed("<#\nrd /s /q C:\\fake\n#>"), Assessment::Pass);
    for text in [
        "Get-ChildItem\nGet-Date",
        "@'\nit's\na note\n'@ | Set-Content fake.txt",
        "Remove-Item build `\n  -Recurse `\n  -WhatIf",
        "Stop-Service W3SVC -WhatIf\r\nGet-Service",
        "# don't: Remove-Item build -Recurse\nGet-Date",
        "git commit -m 'it\u{2019}s done'",
        "Dear all,\nit's done; we\u{2019}ll see.\n",
    ] {
        assert_eq!((exec(text), typed(text)), (Assessment::Pass, Assessment::Pass), "{text}");
    }
}
