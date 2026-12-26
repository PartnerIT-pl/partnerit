//! The measurement scripts of the gate in the PowerShell they are written for: Windows PowerShell 5.1, which every Windows has.
//! Other tests give a fake worker's answer to the reader; here the script runs on real files, services and registry keys. It
//! works in a temporary directory and under a registry key of its own, and removes both.
#![cfg(windows)]

use partnerit_classify::powershell::ps_classify;
use partnerit_gate::powershell::{ps_measure_command, read_ps_measure, PsReading};
use partnerit_gate::report::{Note, Outcome};
use partnerit_gate::Limits;
use std::path::Path;
use std::process::Command;

const KEY: &str = r"HKCU:\Software\PartnerIT-gate-test";

/// Runs `script` as a file, with a file's encoding that Windows PowerShell 5.1 reads as UTF-8; its output, and nothing on stderr.
fn powershell(dir: &Path, script: &str) -> String {
    let file = dir.join("measure.ps1");
    std::fs::write(&file, format!("\u{feff}[Console]::OutputEncoding = [Text.Encoding]::UTF8\r\nif ($PSVersionTable.PSVersion.Major -ne 5) {{ throw 'not 5.1' }}\r\n{script}\r\n'errors left: ' + $global:Error.Count\r\n")).unwrap();
    let out = Command::new("powershell.exe").args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]).arg(&file).current_dir(dir).output().unwrap();
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned());
    assert!(out.status.success() && stderr.trim().is_empty(), "{stdout}\n{stderr}\n{script}");
    stdout
}

/// What the gate tells of each risk of `command` after its measurement on this computer.
fn measured(dir: &Path, command: &str) -> Vec<PsReading> {
    let (risks, limits) = (ps_classify(command), Limits::default());
    assert!(!risks.is_empty(), "no risk in {command}");
    let plan = ps_measure_command(command, &risks, &limits);
    let out = powershell(dir, plan.script.as_deref().unwrap_or_else(|| panic!("no measurement for {command}: {:?}", plan.parts)));
    println!("--- {command}\n{out}");
    assert!(out.contains("errors left: 0"), "the measurement leaves the session's $Error as it was: {out}");
    risks.iter().zip(plan.parts).enumerate().map(|(i, (r, p))| read_ps_measure(i, r, &out, p.note, &limits)).collect()
}

fn one(dir: &Path, command: &str) -> PsReading {
    let mut all = measured(dir, command);
    assert_eq!(all.len(), 1, "{command}");
    all.remove(0)
}

fn icacls(path: &Path, args: &[&str]) {
    let out = Command::new("icacls").arg(path).args(args).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
}

#[test]
fn a_removal_counts_files_and_says_what_it_may_not_read() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let old = dir.join("old żółw [1]");
    std::fs::create_dir_all(old.join("deep")).unwrap();
    std::fs::write(old.join("a.txt"), [b'x'; 1000]).unwrap();
    std::fs::write(old.join("deep").join("b.txt"), [b'x'; 24]).unwrap();
    std::fs::write(old.join("deep").join(".hidden"), [b'x'; 1]).unwrap();
    let path = old.display();

    let r = one(dir, &format!("Remove-Item -LiteralPath '{path}' -Recurse -Force"));
    assert_eq!(r.outcome, Outcome::PsRemove { files: 3, bytes: 1025, directories: 2, capped_at: None });
    assert_eq!((r.items.len(), r.notes), (3, vec![]));
    assert!(r.items.iter().any(|i| i.ends_with(r"old żółw [1]\a.txt")), "{:?}", r.items);
    // PowerShell 5.1 itself matches nothing below a folder with brackets that a pattern found, and removes nothing.
    assert_eq!(one(dir, r"Remove-Item .\old*\deep\* -Recurse").outcome, Outcome::PsRemoveNothing);
    std::fs::create_dir_all(dir.join("new 1").join("deep")).unwrap();
    std::fs::write(dir.join("new 1").join("deep").join("d.txt"), [b'x'; 7]).unwrap();
    assert_eq!(one(dir, r"Remove-Item .\new*\deep\* -Recurse").outcome, Outcome::PsRemove { files: 1, bytes: 7, directories: 0, capped_at: None });
    // The pipe names the folder and what is in it: the two files below `deep` count twice, more than will go but never less.
    assert_eq!(one(dir, &format!("Get-ChildItem '{}' -Recurse | Remove-Item -Recurse", dir.join("old*").display())).outcome, Outcome::PsRemove { files: 5, bytes: 1050, directories: 1, capped_at: None });
    let r = one(dir, &format!(r"Remove-Item '{}\gone' -Recurse", dir.display()));
    assert_eq!((r.outcome, r.notes), (Outcome::PsRemoveNothing, vec![]), "what does not exist is nothing, without a remark");

    // A directory inside that this account may not list: a part is missing. The whole of one: an error, not "nothing".
    let closed = old.join("closed");
    std::fs::create_dir(&closed).unwrap();
    std::fs::write(closed.join("c.txt"), "x").unwrap();
    let everyone = "*S-1-1-0:(OI)(CI)(RX)";
    icacls(&closed, &["/deny", everyone]);
    let part = one(dir, &format!("Remove-Item -LiteralPath '{path}' -Recurse -Force"));
    let whole = one(dir, &format!(r"Remove-Item '{}\deep*\..\closed\*' -Recurse", path.to_string().replace("[1]", "?1?")));
    let pattern = one(dir, &format!(r"Remove-Item '{}\*' -Recurse", closed.display().to_string().replace("[1]", "``[1``]")));
    icacls(&closed, &["/remove:d", "*S-1-1-0"]);
    assert!(matches!(part.outcome, Outcome::PsRemove { files: 3, .. }) && part.notes == [Note::CountIncomplete], "{part:?}");
    println!("whole: {whole:?}\npattern: {pattern:?}");
    assert!(!matches!(pattern.outcome, Outcome::PsRemove { .. }), "{pattern:?}");

    let plain = dir.join("plain");
    std::fs::create_dir(&plain).unwrap();
    std::fs::write(plain.join("c.txt"), "x").unwrap();
    icacls(&plain, &["/deny", everyone]);
    let pattern = one(dir, &format!(r"Remove-Item '{}\*' -Recurse", plain.display()));
    icacls(&plain, &["/remove:d", "*S-1-1-0"]);
    assert!(matches!(&pattern.notes[..], [Note::PsError { error }] if error == "UnauthorizedAccessException"), "{pattern:?}");
    assert!(old.join("a.txt").exists() && old.join("deep").join("b.txt").exists() && plain.join("c.txt").exists(), "a measurement removes nothing");
}

#[test]
fn services_and_the_computer_are_described() {
    let d = tempfile::tempdir().unwrap();
    let Outcome::PsServices { services, .. } = one(d.path(), "Stop-Service -Name nsi -Force").outcome else { panic!("nsi is on every Windows") };
    assert_eq!((services[0].name.as_str(), services[0].status.as_str(), services[0].start_type.as_str()), ("nsi", "Running", "Automatic"));
    assert!(services[0].running_dependents.iter().any(|d| d == "Dhcp"), "{services:?}");
    assert_eq!(one(d.path(), "Stop-Service partnerit-does-not-exist").outcome, Outcome::PsServiceNotFound);
    let r = one(d.path(), "Restart-Computer -Force");
    let Outcome::PsComputer { name, boot, .. } = &r.outcome else { panic!("{r:?}") };
    assert!(name.eq_ignore_ascii_case(&std::env::var("COMPUTERNAME").unwrap()) && boot.is_some(), "{r:?}");
    // One line for another computer is not measured here, and the other one is.
    let command = "Stop-Service RpcSs -Force; Invoke-Command -ComputerName web01 { Restart-Computer }";
    let risks = ps_classify(command);
    let plan = ps_measure_command(command, &risks, &Limits::default());
    assert!(plan.parts[0].code.is_some() && plan.parts[1].skip.is_some());
}

#[test]
fn registry_keys_and_values_are_counted() {
    struct Key;
    impl Drop for Key {
        fn drop(&mut self) {
            let _ = Command::new("reg").args(["delete", r"HKCU\Software\PartnerIT-gate-test", "/f"]).output();
        }
    }
    let _key = Key;
    let d = tempfile::tempdir().unwrap();
    powershell(d.path(), &format!(r"$null = New-Item '{KEY}\sub\deep' -Force; $null = New-ItemProperty '{KEY}\sub' -Name one -Value 1; $null = New-ItemProperty '{KEY}\sub' -Name two -Value 2"));
    assert_eq!(one(d.path(), &format!(r"Remove-ItemProperty -Path '{KEY}\sub' -Name one,three")).outcome, Outcome::PsRegistryValues { values: 1 });
    assert_eq!(one(d.path(), r"reg delete HKCU\Software\PartnerIT-gate-test\sub /v two /f").outcome, Outcome::PsRegistryValues { values: 1 });
    assert_eq!(one(d.path(), r"reg delete HKCU\Software\PartnerIT-gate-test\sub /v none /f").outcome, Outcome::PsRegistryValues { values: 0 });
    let r = one(d.path(), r"reg delete HKCU\Software\PartnerIT-gate-test\sub /f");
    assert!(matches!(r.outcome, Outcome::PsRemove { directories: 2, .. }), "{r:?}");
    assert_eq!(one(d.path(), r"reg delete HKCU\Software\PartnerIT-gate-test\gone /f").outcome, Outcome::PsRemoveNothing);
    // A key that only the system may open is not reported as missing.
    let r = one(d.path(), r"reg delete HKLM\SECURITY /f");
    assert!(matches!(&r.notes[..], [Note::PsError { .. }]), "{r:?}");
}
