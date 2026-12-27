//! The local gate on a Windows line (job-gbr8): the agent's own PowerShell and `cmd` commands are held as its POSIX ones
//! are, once each, and ordinary work is not.

use partnerit_classify::guard::assess_local_in;
use partnerit_classify::{Dialect, PosixRisk};

fn on(line: &str, dialect: Dialect) -> Vec<String> {
    assess_local_in(line, dialect).iter().map(|r| format!("{}|{}", r.kind(), r.label())).collect()
}

fn windows(line: &str) -> Vec<String> {
    on(line, Dialect::Windows)
}

#[test]
fn risky_commands_are_held_once() {
    let mut wrong = Vec::new();
    for (line, want) in [
        // PowerShell.
        ("Remove-Item -Recurse -Force .\\build", "ps-remove|remove-item -Recurse/-Force"),
        ("Remove-Item -Recurse -Force C:\\Temp\\fake", "ps-remove|remove-item -Recurse/-Force"),
        ("ri .\\build -r -fo", "ps-remove|ri -Recurse/-Force"),
        ("Get-ChildItem .\\build | Remove-Item", "ps-remove|… | remove-item"),
        ("Clear-EventLog -LogName Application", "ps-reg|clear-eventlog"),
        ("Stop-Computer", "ps-computer|stop-computer"),
        ("Restart-Computer -Force", "ps-computer|restart-computer"),
        ("Format-Volume -DriveLetter D", "ps-disk|format-volume"),
        ("Stop-Service W3SVC", "ps-service|stop-service"),
        ("spsv W3SVC", "ps-service|spsv"),
        ("Set-Service W3SVC -StartupType:Disabled", "ps-service|set-service"),
        ("Set-NetFirewallProfile -All -Enabled:$false", "ps-other|set-netfirewallprofile"),
        ("Stop-Service W3SVC '-WhatIf'", "ps-service|stop-service"),
        ("Microsoft.PowerShell.Management\\Stop-Service W3SVC", "ps-service|stop-service"),
        ("& 'Stop-Service' W3SVC", "ps-service|stop-service"),
        // Inside another construct of the language.
        ("$r = Stop-Service W3SVC -PassThru", "ps-service|stop-service"),
        ("$old = Remove-Item .\\build -Recurse", "ps-remove|remove-item -Recurse/-Force"),
        ("if (Test-Path build) { Remove-Item build -Recurse -Force }", "ps-remove|remove-item -Recurse/-Force"),
        ("(Stop-Service W3SVC -PassThru).Status", "ps-service|stop-service"),
        ("try { Restart-Service W3SVC } catch { Write-Host failed }", "ps-service|restart-service"),
        ("Start-Process -Wait shutdown -ArgumentList '/r','/t','0'", "ps-computer|shutdown"),
        ("powershell -NoProfile -Command \"Remove-Item .\\build -Recurse -Force\"", "ps-remove|remove-item -Recurse/-Force"),
        ("pwsh -c 'Get-ChildItem .\\build | Remove-Item'", "ps-remove|… | remove-item"),
        ("iex 'Stop-Service W3SVC'", "ps-service|stop-service"),
        ("Get-ChildItem .\\build |\n  Remove-Item", "ps-remove|… | remove-item"),
        ("Remove-Item (gci .\\build | select -First 1) -Recurse", "ps-remove|remove-item -Recurse/-Force"),
        ("Get-Item (Remove-Item .\\build -Recurse) -WhatIf", "ps-remove|remove-item -Recurse/-Force"),
        ("Stop-Service x -WhatIf; iex 'Stop-Serv`ice y'", "ps-service|stop-service"),
        ("Stop-Service x -WhatIf; iex 'Stop-Service y'", "ps-service|stop-service"),
        ("return Stop-Service x", "ps-service|stop-service"),
        ("iex \"Stop-Service $x\"", "ps-service|stop-service"),
        ("if exist build rd /s /q build", "ps-remove|rd /s"),
        // Programs and `cmd`.
        ("reg delete HKCU\\Software\\Fake /f", "ps-reg|reg delete"),
        ("reg.exe delete HKCU\\Software\\Fake /f", "ps-reg|reg delete"),
        ("C:\\Windows\\System32\\shutdown.exe /r /t 0", "ps-computer|shutdown"),
        ("$out = C:\\Windows\\System32\\reg.exe delete HKCU\\Software\\Fake /f", "ps-reg|reg delete"),
        ("net user fake /delete", "ps-ad|net user /delete"),
        // The commands added on 2026-12-27 (job-8vg.55).
        ("net user fake /del", "ps-ad|net user /delete"),
        ("Stop-Process -Name node -Force", "ps-other|stop-process"),
        ("Get-Process node | Stop-Process", "ps-other|stop-process"),
        ("Get-Process node | kill", "ps-other|kill"),
        ("taskkill /F /IM node.exe /T", "ps-other|taskkill"),
        ("taskkill //F //IM node.exe", "ps-other|taskkill"),
        ("Set-ExecutionPolicy Bypass -Scope Process -Force", "ps-other|set-executionpolicy"),
        ("bcdedit -set testsigning on", "ps-other|bcdedit"),
        ("vssadmin delete shadows /all", "ps-other|vssadmin delete"),
        ("cmd /c \"reg delete HKCU\\Software\\Fake /f\"", "ps-reg|reg delete"),
        ("cmd /c rd /s /q build", "ps-remove|rd /s"),
        // `cmd` knows no -WhatIf (job-rfwz).
        ("rd /s /q build -WhatIf", "ps-remove|rd /s"),
        ("rd /s/q build", "ps-remove|rd /s"),
        ("rd/s/q build -WhatIf", "ps-remove|rd /s"),
        ("cmd /c rd /s /q build -WhatIf", "ps-remove|rd /s"),
        ("cmd /c \"del /s /q build\" -WhatIf", "ps-remove|del /s"),
        ("cmd //c \"rmdir /s /q build\"", "ps-remove|rmdir /s"),
        // Git Bash's `rm`, and PowerShell's alias of the same name: one risk. The POSIX one is measured, so it stays when
        // both shells read the same paths.
        ("rm -rf build", "rm|rm -rf"),
        ("rm -r build", "rm|rm -r"),
        ("rm -Recurse -Force build", "rm|rm -Recurse -Force"),
        ("rm -Recurse -Force C:\\Temp\\fake", "ps-remove|rm -Recurse/-Force"),
        ("rm -r a, b", "ps-remove|rm -Recurse/-Force"),
        ("rm -Recurse 'C:\\Temp\\fake dir'", "ps-remove|rm -Recurse/-Force"),
        ("git reset --hard", "git-reset|git reset --hard"),
        ("git push origin --delete old", "git-push-delete|git push --delete"),
        ("git push origin :old", "git-push-delete|git push --delete"),
    ] {
        let got = windows(line);
        if got != [want] {
            wrong.push(format!("{line}\n  want {want}\n  got  {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(windows("Stop-Service a; Stop-Service b").len(), 2);
    assert_eq!(windows("git reset --hard; Stop-Service a; kubectl delete ns x").len(), 3);
}

#[test]
fn ordinary_work_is_not_held() {
    let mut wrong = Vec::new();
    for line in [
        "Get-ChildItem",
        "Get-ChildItem C:\\Temp -Recurse -Force | Select-Object -First 5",
        "gci -r *.rs | sls 'Stop-Service'",
        "git status; git diff --stat",
        "git commit -m \"it\u{2019}s done\"",
        "git commit -m \"Hold Stop-Service, Clear-EventLog and reg delete for approval\"",
        "git commit -m 'Remove-Item -Recurse -Force is held; shutdown /r too'",
        "git commit -m @'\nGuards: don't pass these\n\nStop-Service x\nRemove-Item -Recurse -Force build\nreg delete HKCU\\x\n'@",
        "git commit -m @\"\nit's \"done\"\nshutdown /r\n\"@; git status",
        "npm run build",
        "npm ci; npm test -- --watch=false",
        "cargo test -p fake",
        "node scripts/restart.js",
        "rg \"Format-Volume|diskpart\" src",
        "Select-String -Path *.md -Pattern 'reg delete'",
        "Get-Help Stop-Computer",
        "Get-Command Remove-Item",
        "Write-Host 'Stop-Service x'",
        "Write-Output \"Clear-EventLog\"",
        "Get-Content .\\Stop-Service.md",
        "Remove-Item .\\notes.txt",
        "del notes.txt",
        "rm notes.txt",
        "reg query HKCU\\Software\\Fake",
        "net user",
        "shutdown /a",
        "Get-Service W3SVC | Format-Table",
        "Start-Service W3SVC",
        "Set-Service W3SVC -StartupType Manual",
        "Get-Process | Where-Object { $_.Name -eq 'rd' }",
        "$x = 5; $y = \"Stop-Service\"",
        "# Stop-Service x",
        "<# Stop-Service x\nreg delete HKCU\\x #>\nGet-Date",
        "cmd /c dir /s build",
        "mkdir build && cd build && cmake ..",
        // Nothing is changed with -WhatIf.
        "Remove-Item -Recurse -Force .\\build -WhatIf",
        "Remove-Item -Recurse -Force .\\build -WhatIf:$true",
        "Remove-Item .\\build `\n  -Recurse `\n  -Force `\n  -WhatIf",
        "Get-ChildItem build | Remove-Item -WhatIf",
        "Stop-Service W3SVC -WhatIf",
        "Stop-Process -Id 4120 -Force",
        "Stop-Process -Name node -WhatIf",
        "Get-Process node | Stop-Process -WhatIf",
        "Get-Process -Name node",
        "taskkill /PID 4120 /F",
        "taskkill //PID 4120 //F //T",
        "kill 4120",
        "powershell -ExecutionPolicy Bypass -File build.ps1",
        "Set-Content notes.txt @'\nit's; Stop-Service y\n'@",
        "shutdown /a; Get-Date",
        "$r = Stop-Computer -WhatIf",
        "powershell -Command \"Stop-Service W3SVC -WhatIf\"",
        "(Stop-Service W3SVC -WhatIf)",
        "Stop-Service (Get-Content list.txt) -WhatIf",
        "Remove-Item (Join-Path $a b) -Recurse -Force -WhatIf",
        // Text for a file.
        "@'\nit's a script\nStop-Service x\nRemove-Item -Recurse y\n'@ | Set-Content fake.ps1",
        "'Stop-Service x' | Out-File fake.ps1",
    ] {
        let got = windows(line);
        if !got.is_empty() {
            wrong.push(format!("{line}\n  got {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn what_if_releases_only_its_own_command() {
    for line in ["Get-Item y -WhatIf; Stop-Service x", "Stop-Service x # -WhatIf", "Stop-Service x -WhatIf:$false", "Stop-Service x \u{201C}-WhatIf\u{201D}"] {
        assert_eq!(windows(line), ["ps-service|stop-service"], "{line}");
    }
    for line in [
        "Get-Item (Stop-Service x) -WhatIf",
        "powershell -Command Get-Date -WhatIf `; Stop-Service x",
        "Get-Item \"$(Stop-Service x)\" -WhatIf",
        "Stop-Service (Get-Item y) -WhatIf; $r = Stop-Service z",
        "Stop-Service (Stop-Service y -PassThru) -WhatIf",
        "Stop-Service (Get-Item y) -WhatIf; powershell -Command 'Stop-Service z'",
        // `Stop-Service z`
        "Stop-Service (Get-Item y) -WhatIf; pwsh -EncodedCommand UwB0AG8AcAAtAFMAZQByAHYAaQBjAGUAIAB6AA==",
    ] {
        assert_eq!(windows(line), ["ps-service|stop-service"], "{line}");
    }
}

/// A POSIX line has the rules it had: the names are not commands there.
#[test]
fn a_posix_line_is_not_read_as_powershell() {
    for line in ["Remove-Item -Recurse -Force build", "reg delete HKCU\\x", "Stop-Computer", "shutdown -r now"] {
        assert_eq!(on(line, Dialect::Posix), Vec::<String>::new(), "{line}");
    }
    assert!(assess_local_in("Stop-Computer", Dialect::Windows).iter().all(|r| matches!(r, PosixRisk::PowerShell(_)) && r.dir().is_none()));
}
