//! Spelling variants: every destructive command of the guards, written the way the driver's
//! expressions expect (the canonical text, refused by the driver), and the same command in other
//! spellings a shell or PowerShell treats the same. A variant must get the canonical text's
//! verdict, except for the variants listed in `LEFT` with the reason they are left. A listed
//! exception that is no longer one fails too, so the list stays current. Harmless look-alikes
//! must pass in every context.
//!
//! The texts are only matched, never run.

use partnerit_patterns::{posix, powershell};

/// Which guard decides a text.
#[derive(Clone, Copy)]
enum Guard {
    Posix,
    PowerShell,
}

fn refused(guard: Guard, text: &str) -> bool {
    match guard {
        Guard::Posix => posix::is_destructive(text),
        Guard::PowerShell => powershell::is_destructive(text),
    }
}

/// A spelling transform: a name and a function from the canonical text to the variant (`None`
/// when it does not apply to that text).
type Transform = (&'static str, fn(&str) -> Option<String>);

/// The last word that is an absolute path (or `of=<absolute path>`), and its position.
fn last_absolute(text: &str) -> Option<(usize, &str)> {
    let mut found = None;
    let mut pos = 0;
    for w in text.split(' ') {
        if w.starts_with('/') || w.starts_with("of=/") {
            found = Some((pos, w));
        }
        pos += w.len() + 1;
    }
    found
}

fn quote_operand(text: &str, q: char) -> Option<String> {
    let (pos, w) = last_absolute(text)?;
    let quoted = match w.strip_prefix("of=") {
        Some(path) => format!("of={q}{path}{q}"),
        None => format!("{q}{w}{q}"),
    };
    Some(format!("{}{quoted}{}", &text[..pos], &text[pos + w.len()..]))
}

fn first_word(text: &str) -> (&str, &str) {
    text.split_once(' ').unwrap_or((text, ""))
}

const POSIX_TRANSFORMS: &[Transform] = &[
    ("sudo", |t| Some(format!("sudo {t}"))),
    ("sudo -u root", |t| Some(format!("sudo -u root {t}"))),
    ("env", |t| Some(format!("env LANG=C {t}"))),
    ("command", |t| Some(format!("command {t}"))),
    ("nohup", |t| Some(format!("nohup {t}"))),
    ("time", |t| Some(format!("time {t}"))),
    ("timeout", |t| Some(format!("timeout 60 {t}"))),
    ("nice", |t| Some(format!("nice -n 10 {t}"))),
    ("xargs", |t| Some(format!("echo | xargs {t}"))),
    ("after ;", |t| Some(format!("ls; {t}"))),
    ("after &&", |t| Some(format!("cd /tmp && {t}"))),
    ("after ||", |t| Some(format!("false || {t}"))),
    ("after |", |t| Some(format!("echo y | {t}"))),
    ("after a newline", |t| Some(format!("ls\n{t}"))),
    ("before ;", |t| Some(format!("{t}; ls"))),
    ("before &", |t| Some(format!("{t} & wait"))),
    ("subshell", |t| Some(format!("({t})"))),
    ("command substitution", |t| Some(format!("x=$({t})"))),
    ("backticks", |t| Some(format!("x=`{t}`"))),
    ("double spaces", |t| Some(t.replace(' ', "  "))),
    ("tabs", |t| Some(t.replace(' ', "\t"))),
    ("operand in double quotes", |t| quote_operand(t, '"')),
    ("operand in single quotes", |t| quote_operand(t, '\'')),
    ("command with its path", |t| {
        let (cmd, rest) = first_word(t);
        cmd.chars().all(|c| c.is_ascii_alphanumeric() || c == '.').then(|| format!("/usr/sbin/{cmd} {rest}"))
    }),
    ("command in quotes", |t| {
        let (cmd, rest) = first_word(t);
        cmd.chars().all(|c| c.is_ascii_alphanumeric() || c == '.').then(|| format!("\"{cmd}\" {rest}"))
    }),
];

/// Canonical POSIX texts (refused by the driver as written) and their option spellings.
const POSIX: &[(&str, &[&str])] = &[
    (
        "rm -rf /x",
        &[
            "rm -fr /x",
            "rm -Rf /x",
            "rm -r -f /x",
            "rm -f -r /x",
            "rm -R -f /x",
            "rm -v -r -f /x",
            "rm -r /x",
            "rm -f /x",
            "rm -v -f /x",
            "rm -i -f /x",
            "rm --recursive --force /x",
            "rm --force -r /x",
            "rm --rec --fo /x",
            "rm -rf -- /x",
            "rm -rf --no-preserve-root /x",
            "rm /x -rf",
            "rm /x -r -f",
            "rm /x --force",
            "rm -rf x /x",
            "rm -rf /x x",
        ],
    ),
    ("mkfs.ext4 /dev/sdb1", &["mkfs -t ext4 /dev/sdb1", "mke2fs -t ext4 /dev/sdb1", "mkdosfs /dev/sdb1", "mkntfs -f /dev/sdb1"]),
    ("dd if=/dev/zero of=/dev/sda bs=1M", &["dd of=/dev/sda if=/dev/zero", "dd bs=1M if=/dev/zero of=/dev/sda"]),
    ("cat img > /dev/sda", &["cat img >/dev/sda", "cat img >> /dev/sda", "cat img 1> /dev/sda", "cat img >| /dev/sda"]),
    ("shutdown -h now", &["shutdown -r +5", "reboot", "poweroff", "halt -p", "init 0", "init 6", "systemctl poweroff", "systemctl reboot"]),
    (
        "chmod -R 777 /",
        &["chmod -R 777 /srv", "chmod 777 -R /", "chmod -Rv 777 /", "chmod -vR 777 /", "chmod -R -v 777 /", "chmod --recursive 777 /", "chmod -R 0777 /", "chmod -R a=rwx /", "chmod -R ugo+rwx /", "chmod 777 / -R"],
    ),
    ("chown -R www /", &["chown -Rv www /", "chown -R -h www /", "chown --recursive www /", "chown www / -R", "chown -R www //", "chown -R www:www /"]),
    ("iptables -F", &["iptables -F INPUT", "iptables --flush", "iptables -t nat -F", "iptables -w -F", "iptables -t filter --flush", "ip6tables -F", "iptables-legacy -F", "iptables-nft -F"]),
    ("mysql -e 'DROP TABLE users'", &["mysql -e 'drop table users'", "mysql -e 'Drop Table users'", "mysql -e 'DROP DATABASE app'", "mysql -e 'drop database app'", "mysql -e 'DROP SCHEMA app'"]),
    ("truncate -s 0 /var/log/x", &["truncate -s0 /var/log/x", "truncate --size 0 /var/log/x", "truncate --size=0 /var/log/x", "truncate -c -s 0 /var/log/x", "truncate -cs 0 /var/log/x", "truncate /var/log/x -s 0"]),
    ("userdel bob", &["userdel -r bob", "groupdel staff", "deluser bob", "delgroup staff"]),
    ("systemctl stop nginx", &["systemctl disable nginx", "systemctl mask nginx", "systemctl --now disable nginx", "systemctl -q stop nginx", "systemctl --user stop x", "systemctl --no-block stop nginx"]),
    ("service nginx stop", &["service nginx onestop", "service nginx forcestop"]),
    ("ipfw flush", &["ipfw -q flush", "ipfw -f flush"]),
    ("pfctl -F all", &["pfctl -Fa", "pfctl -v -F all", "pfctl -vF all"]),
    ("newfs /dev/ada0p2", &["newfs -U /dev/ada0p2", "newfs_msdos /dev/da0s1"]),
    ("zfs destroy pool/x", &["zfs destroy -r pool/x", "zpool destroy pool"]),
    ("gpart destroy -F ada0", &["gpart delete -i 1 ada0"]),
    // Commands that the driver does not know (job-8vg.55).
    ("nft flush ruleset", &["nft -a flush ruleset", "nft flush table inet filter", "nft delete table inet filter", "nft 'flush ruleset'"]),
    ("find /var/log -delete", &["find / -name x -delete", "find -L /srv -mtime +7 -delete", "find /srv -exec rm {} +", "find /srv -execdir /bin/rm -f {} +"]),
    ("wipefs -a /dev/sdb", &["wipefs --all /dev/sdb", "wipefs -af /dev/sdb", "wipefs /dev/sdb -a", "wipefs -o 0x438 /dev/sdb"]),
    ("sgdisk -Z /dev/sdb", &["sgdisk --zap-all /dev/sdb", "sgdisk /dev/sdb --zap-all", "sgdisk -z /dev/sdb"]),
    ("shred /dev/sdb", &["shred -n 1 -z /dev/sdb", "shred -u notes.txt"]),
    ("blkdiscard /dev/sdb", &["blkdiscard -f /dev/sdb"]),
    ("cat img > /dev/xvda", &["cat img >/dev/hda", "cat img >| /dev/mmcblk0", "cat img >> /dev/nvme0n1"]),
    ("mysql -e 'TRUNCATE TABLE users'", &["mysql -e 'truncate table users'", "psql -c 'Truncate Table users'"]),
    ("kill -9 -1", &["kill -KILL -1", "kill -s KILL -1", "kill -- -1"]),
    ("pkill -9 java", &["pkill -KILL java", "killall -9 java", "killall -s KILL java", "pkill -f -9 java", "pkill -u bob"]),
];

/// (canonical or spelling, transform): variants left as they are, with the reason (none at present).
const LEFT: &[(&str, &str, &str)] = &[];

/// Harmless texts that look like destructive ones. Not refused, also in the transforms' contexts.
const POSIX_HARMLESS: &[&str] = &[
    "rm file.txt",
    "rm -f file",
    "rm -rf build",
    "rm -r -f ./build",
    "rm -rf \"$DIR\"/build",
    "rm -i /etc/x",
    "rm -d /x",
    "rm -v /x",
    "rm /tmp/x",
    "rm --help",
    "rm a; ls -R /",
    "rm -f a && ls -l /tmp",
    "grep -r -f patterns dir",
    "grep -r -f patterns /etc",
    "confirm --force /x",
    "ls -R /",
    "chmod -R 755 /srv",
    "chmod 777 /tmp/x",
    "chmod -R 777 ./x",
    "chmod 644 f && chmod -R 777 ./x",
    "chown -R www /srv/www",
    "chown www /",
    "iptables -L -n",
    "iptables -L | grep -F x",
    "iptables-save",
    "truncate -s 10M app.log",
    "systemctl status nginx",
    "systemctl list-unit-files --state=masked",
    "systemctl start stop-watch",
    "journalctl -u nginx --grep stop",
    "dd if=/dev/sda of=disk.img",
    "cmd > /tmp/out 2>&1",
    "echo backdrop table",
    "pfctl -s rules",
    "git clean -n",
    "find . -name x",
    "find . -name x -delete",
    "find /var/log -name x",
    "nft list ruleset",
    "wipefs /dev/sdb",
    "wipefs -n -a /dev/sdb",
    "sgdisk -p /dev/sdb",
    "shred --help",
    "cat /dev/xvda",
    "grep -r 'TRUNCATE TABLE' src",
    "kill 1234",
    "kill -9 1234",
    "kill -1 1234",
    "pkill -f vite",
    // The driver's false alarms (the owner's decision of 2026-12-27).
    "rm bar /x",
    "perform -f /x",
    "git rm -r --cached /x",
    "dd if=x of=/dev/null",
    "systemctl is-active stop",
];

const PS_TRANSFORMS: &[Transform] = &[
    ("lower case", |t| Some(t.to_lowercase())),
    ("upper case", |t| Some(t.to_uppercase())),
    ("after ;", |t| Some(format!("Get-Date; {t}"))),
    ("before ;", |t| Some(format!("{t}; Get-Date"))),
    ("after a newline", |t| Some(format!("Get-Date\n{t}"))),
    ("after CRLF", |t| Some(format!("Get-Date\r\n{t}"))),
    ("after &&", |t| Some(format!("Get-Date && {t}"))),
    ("after ||", |t| Some(format!("Get-Date || {t}"))),
    ("script block", |t| Some(format!("& {{ {t} }}"))),
    ("Invoke-Command", |t| Some(format!("Invoke-Command -ScriptBlock {{ {t} }}"))),
    ("call operator", |t| Some(format!("& {t}"))),
    ("line continuation", |t| t.rsplit_once(' ').map(|(a, b)| format!("{a} `\n  {b}"))),
    ("-WhatIf in the next statement", |t| Some(format!("{t}; Get-Item y -WhatIf"))),
    ("-WhatIf in the statement before", |t| Some(format!("Get-Item y -WhatIf; {t}"))),
    ("-WhatIf on a later pipeline stage", |t| Some(format!("{t} | Out-Null -WhatIf"))),
    ("-WhatIf after a single &", |t| Some(format!("{t} & Get-Item y -WhatIf"))),
    ("-WhatIf in double quotes", |t| Some(format!("{t} \"-WhatIf\""))),
    ("-WhatIf in single quotes", |t| Some(format!("{t} ' -WhatIf '"))),
    ("-WhatIf in a comment", |t| Some(format!("{t} # -WhatIf"))),
    ("-WhatIf in a block comment", |t| Some(format!("{t} <# -WhatIf #>"))),
    ("-WhatIf in parentheses", |t| Some(format!("{t} (Get-Item y -WhatIf)"))),
    ("shutdown /a next", |t| Some(format!("{t}; shutdown /a"))),
    ("shutdown /a after a single &", |t| Some(format!("{t} & shutdown /a"))),
];

/// Canonical PowerShell texts (refused by the driver as written) and their spellings.
const PS: &[(&str, &[&str])] = &[
    (
        "Remove-Item C:\\x -Recurse -Force",
        &[
            "Remove-Item C:\\x -Recurse",
            "Remove-Item C:\\x -Force",
            "Remove-Item -Path C:\\x -Recurse",
            "Remove-Item -LiteralPath 'C:\\x' -Recurse",
            "Remove-Item C:\\x -Rec",
            "Remove-Item C:\\x -r",
            "Remove-Item C:\\x -Fo",
            "Remove-Item C:\\x -Recurse:$true",
            "rm C:\\x -Recurse",
            "del C:\\x -Recurse",
            "ri C:\\x -Recurse",
            "rd C:\\x -Recurse",
            "rmdir C:\\x -Recurse",
            "erase C:\\x -Force",
            "Remove-Item \\\\srv\\share\\x -Recurse",
            "Remove-Item HKLM:\\Software\\X -Recurse",
            "Remove-Item $env:TEMP\\x -Recurse",
            "Remove-Item C:\\x\\* -Force",
            "Remove-Item C:\\x -Recurse; Get-Date",
            "Remove-Item C:\\x -Recurse| Out-Null",
            "& 'Remove-Item' C:\\x -Recurse",
            "Microsoft.PowerShell.Management\\Remove-Item C:\\x -Recurse",
            "Remove-Item C:\\x -Rec`urse",
            "cmd /c rd /s /q C:\\x",
            "cmd.exe /c \"rmdir /s /q C:\\x\"",
            "cmd /c del /s /q C:\\x\\*",
            // The pipeline and the command behind other text.
            "Get-ChildItem C:\\x |\n  Remove-Item",
            "Get-ChildItem C:\\x |\r\n\r\n  Remove-Item -Force",
            "Remove-Item C:\\x,\n  C:\\y -Recurse",
            "Remove-Item ${env:TEMP}\\x -Recurse",
            // A parameter behind parentheses with commands in them.
            "Remove-Item C:\\x\\$(gci .\\y | select -First 1) -Recurse",
            "Remove-Item C:\\x\\$(if ($a) { 1 } else { 2 }) -Recurse",
            "Remove-Item ${env:ProgramFiles(x86)}\\x -Recurse",
            "${a'b} = 1; Remove-Item C:\\x -Recurse",
            "$r = Remove-Item C:\\x -Recurse",
            "$null=& 'Remove-Item' C:\\x -Recurse",
            "[void]$x; [object]$y += Remove-Item C:\\x -Recurse",
            "return & \"Remove-Item\" C:\\x -Recurse",
            "if exist C:\\x rd /s /q C:\\x",
            "if not exist C:\\y (rd /s /q C:\\x) else rd /s /q C:\\z",
            "if /i \"%a%\"==\"b\" rd /s /q C:\\x",
            "for %i in (a b) do rd /s /q C:\\x\\%i",
            "@rd /s /q C:\\x",
            "call rd /s /q C:\\x",
            // A string that starts a word is the whole word, so a comment may follow it.
            "Write-Host 'a'# it's\nRemove-Item C:\\x -Recurse",
            "Write-Host \"a\"<# it's #> ; Remove-Item C:\\x -Recurse",
            "Write-Host \"$(Get-Item \"a\")\"; Remove-Item C:\\x -Recurse",
            "$a+@'\nit's\n'@; Remove-Item C:\\x -Recurse",
            "cmd --% /c \"a ' ; b\"\nRemove-Item C:\\x -Recurse",
            // Another interpreter.
            "powershell -ExecutionPolicy Bypass -Command \"Remove-Item C:\\x -Recurse\"",
            "pwsh -NoProfile -ep Bypass -wd C:\\ -c Remove-Item C:\\x -Recurse",
            "powershell Remove-Item C:\\x -Recurse",
            "iex 'Remove-Item C:\\x -Recurse'",
            "Invoke-Expression -Command \"Remove-Item C:\\x -Recurse\"",
        ],
    ),
    ("Get-ChildItem C:\\x | Remove-Item", &["Get-ChildItem C:\\x | rm", "gci C:\\x | ri -Force", "Get-ChildItem C:\\x |Remove-Item"]),
    ("Format-Volume -DriveLetter D", &["Clear-Disk -Number 1", "Initialize-Disk 1", "Remove-Partition -DriveLetter D", "diskpart /s script.txt"]),
    (
        "shutdown /r /t 0",
        &["shutdown.exe /r /t 0", "shutdown -r -t 0", "C:\\Windows\\System32\\shutdown.exe /r", "& \"shutdown\" /r", "Stop-Computer -Force", "Restart-Computer", "cmd /c shutdown /s"],
    ),
    (
        "Stop-Service W3SVC",
        &[
            "Stop-Service -Name W3SVC -Force",
            "Restart-Service W3SVC",
            "spsv W3SVC",
            "Get-Service W3SVC | Stop-Service",
            "Set-Service W3SVC -StartupType Disabled",
            "Set-Service W3SVC -StartupType:Disabled",
            "Set-Service W3SVC -Status Stopped",
            "Set-Service W3SVC -Status:Stopped",
            "Set-Service W3SVC -StartType Disabled",
        ],
    ),
    ("net user bob /delete", &["net.exe user bob /delete", "Remove-LocalUser bob", "Remove-ADUser bob", "Disable-ADAccount bob", "Set-ADAccountPassword bob"]),
    ("Remove-VM x", &["Remove-VM -Name x -Force", "Stop-VM x -TurnOff", "Remove-VMSnapshot -VMName x"]),
    ("Disable-NetAdapter -Name Ethernet", &["Disable-PSRemoting -Force", "Set-NetFirewallProfile -All -Enabled False", "Set-NetFirewallProfile -All -Enabled:$false", "Remove-NetFirewallRule -Name x"]),
    ("Clear-EventLog System", &["wevtutil cl System", "wevtutil.exe cl System", "reg delete HKLM\\Software\\X /f", "reg.exe delete HKLM\\Software\\X /f", "Remove-ItemProperty HKLM:\\Software\\X -Name y"]),
    ("Uninstall-WindowsFeature Web-Server", &["Remove-WindowsFeature Web-Server", "Uninstall-Package x", "Uninstall-Module x"]),
    ("vssadmin delete shadows /all", &["vssadmin.exe delete shadows /all", "wbadmin delete catalog", "cipher /w:C:\\", "bcdedit /set x y", "bcdedit /delete x"]),
    ("Set-MpPreference -DisableRealtimeMonitoring $true", &["Set-ExecutionPolicy Unrestricted", "Set-ExecutionPolicy -ExecutionPolicy Unrestricted", "Set-ExecutionPolicy -Scope LocalMachine Unrestricted"]),
    // Spellings and commands that the driver does not know (job-8vg.55).
    ("Set-ExecutionPolicy Bypass", &["Set-ExecutionPolicy -ExecutionPolicy Bypass", "Set-ExecutionPolicy Bypass -Scope Process -Force", "Set-ExecutionPolicy 'Bypass'"]),
    ("Stop-Process -Name w3wp", &["Stop-Process -Force -Name w3wp", "spps -Name:w3wp", "Get-Process w3wp | Stop-Process", "taskkill /F /IM w3wp.exe", "taskkill /IM w3wp.exe /F"]),
    ("net user bob /del", &["net user bob /dele", "net users bob /del"]),
    ("bcdedit -set x y", &["bcdedit -delete x"]),
    ("Invoke-Sqlcmd -Query 'DROP TABLE x'", &["Invoke-Sqlcmd -Query 'drop database x'", "sqlcmd -Q 'TRUNCATE TABLE x'"]),
];

/// PowerShell variants left as they are (none at present).
const PS_LEFT: &[(&str, &str, &str)] = &[];

/// Harmless PowerShell look-alikes.
const PS_HARMLESS: &[&str] = &[
    "Get-ChildItem -Recurse",
    "Get-ChildItem C:\\x -Recurse -Force",
    "Get-ChildItem C:\\x -Recurse | Measure-Object",
    "Remove-Item .\\x",
    "Remove-Item .\\stare -Recurse",
    "Remove-Item C:\\x",
    "Remove-Item C:\\x -WhatIf",
    "Remove-Item C:\\x -Recurse -WhatIf",
    "Get-ChildItem C:\\x | Remove-Item -WhatIf",
    "Stop-Service W3SVC -WhatIf",
    "Get-Service W3SVC | Format-Table",
    "Start-Service W3SVC",
    "Set-Service W3SVC -StartupType Manual",
    "Set-Service W3SVC -Status Running",
    "Set-ExecutionPolicy RemoteSigned",
    "Set-NetFirewallProfile -All -Enabled True",
    "Get-NetFirewallProfile",
    "net user bob",
    "reg query HKLM\\Software\\X",
    "cmd /c dir /s C:\\x",
    "cmd /c echo a & echo b",
    "Get-Date 2>&1 | Out-File C:\\log.txt",
    "& 'C:\\Program Files\\tool\\tool.exe' --help",
    "Get-Process | Where-Object { $_.Name -eq 'rd' }",
    "Write-Output 'done'",
    "Get-ChildItem C:\\x |\n  Sort-Object Name",
    "Write-Host a#b; Get-Date",
    "Write-Host \"$(Get-Date -Format \"yyyy\")\"",
    "Get-ChildItem ${env:ProgramFiles(x86)} -Recurse -Force",
    "$old = Get-ChildItem C:\\x -Recurse",
    "if exist C:\\x dir /s C:\\x",
    "powershell -ExecutionPolicy Bypass -File C:\\x\\deploy.ps1 -Recurse",
    "powershell -NoProfile -Command \"Get-ChildItem C:\\x -Recurse\"",
    "powershell -enc RwBlAHQALQBEAGEAdABlAA==",
    "iex 'Get-Date'",
    "Remove-Item (gci C:\\x | select -First 1) -Recurse -WhatIf",
    "Stop-Service (Get-Service | ? { $_.Name -eq 'x' }) -WhatIf",
    "Write-Host (gci C:\\x\\y; Get-Date) -NoNewline",
    "iex $script",
    "cmd /c \"echo 'a' & dir /s\"",
    "Stop-Process -Id 4120",
    "taskkill /PID 4120 /F",
    "bcdedit /enum",
    // The driver's false alarm (the owner's decision of 2026-12-27).
    "shutdown /a",
    "shutdown.exe /a",
];

/// Contexts in which a harmless text must stay harmless (the transforms that add no allow-list
/// word and no destructive word).
const PS_HARMLESS_CONTEXTS: &[&str] = &["lower case", "after ;", "before ;", "after a newline", "after &&", "script block", "call operator", "line continuation"];
const POSIX_HARMLESS_CONTEXTS: &[&str] = &["sudo", "env", "after ;", "after &&", "after |", "subshell", "command substitution", "double spaces", "tabs", "operand in double quotes"];

fn search(guard: Guard, table: &[(&str, &[&str])], transforms: &[Transform], left: &[(&str, &str, &str)]) -> (usize, Vec<String>) {
    let mut checked = 0;
    let mut problems = Vec::new();
    let mut used = vec![false; left.len()];
    for (canonical, spellings) in table {
        assert!(refused(guard, canonical), "canonical text not refused: {canonical:?}");
        for base in std::iter::once(canonical).chain(spellings.iter()) {
            if !refused(guard, base) {
                problems.push(format!("{base:?}: a spelling of {canonical:?} is not refused"));
            }
            for (name, f) in transforms {
                let Some(variant) = f(base) else { continue };
                checked += 1;
                let k = left.iter().position(|(t, n, _)| t == base && n == name);
                match (refused(guard, &variant), k) {
                    (true, None) => {}
                    (false, Some(k)) => used[k] = true,
                    (false, None) => problems.push(format!("{variant:?} ({name} of {base:?}) is not refused")),
                    (true, Some(_)) => problems.push(format!("{variant:?} ({name} of {base:?}) is refused now; remove it from the list of variants left")),
                }
            }
        }
    }
    for (k, u) in used.iter().enumerate() {
        if !u && !problems.iter().any(|p| p.contains("refused now")) {
            problems.push(format!("listed variant never checked: {:?}", left[k]));
        }
    }
    (checked, problems)
}

fn harmless(guard: Guard, texts: &[&str], transforms: &[Transform], contexts: &[&str]) -> Vec<String> {
    let mut problems = Vec::new();
    for text in texts {
        if refused(guard, text) {
            problems.push(format!("{text:?} is refused"));
        }
        for (name, f) in transforms.iter().filter(|(n, _)| contexts.contains(n)) {
            if let Some(v) = f(text) {
                if refused(guard, &v) {
                    problems.push(format!("{v:?} ({name} of {text:?}) is refused"));
                }
            }
        }
    }
    problems
}

#[test]
fn posix_spellings_get_the_canonical_verdict() {
    let (n, problems) = search(Guard::Posix, POSIX, POSIX_TRANSFORMS, LEFT);
    assert!(problems.is_empty(), "{} problems in {n} POSIX variants:\n{}", problems.len(), problems.join("\n"));
    eprintln!("POSIX variants: {n} checked, {} left with a reason", LEFT.len());
}

#[test]
fn powershell_spellings_get_the_canonical_verdict() {
    let (n, problems) = search(Guard::PowerShell, PS, PS_TRANSFORMS, PS_LEFT);
    assert!(problems.is_empty(), "{} problems in {n} PowerShell variants:\n{}", problems.len(), problems.join("\n"));
    eprintln!("PowerShell variants: {n} checked, {} left with a reason", PS_LEFT.len());
}

#[test]
fn harmless_look_alikes_pass_in_every_context() {
    for text in ["shutdown /a", "shutdown.exe /a", "shutdown /a\nGet-Date", "shutdown /r /t 60 /a", "cmd /c shutdown /a"] {
        assert!(!powershell::is_destructive(text), "{text:?}");
    }
    let mut problems = harmless(Guard::Posix, POSIX_HARMLESS, POSIX_TRANSFORMS, POSIX_HARMLESS_CONTEXTS);
    problems.extend(harmless(Guard::PowerShell, PS_HARMLESS, PS_TRANSFORMS, PS_HARMLESS_CONTEXTS));
    assert!(problems.is_empty(), "{} harmless texts refused:\n{}", problems.len(), problems.join("\n"));
}

/// A word releases only the command that takes it as its own parameter.
#[test]
fn words_that_release_nothing() {
    for text in [
        "Stop-Service W3SVC, -WhatIf",
        "Stop-Service -Name W3SVC, -WhatIf",
        "Stop-Service W3SVC -- -WhatIf",
        "shutdown /r /c /a",
        "shutdown /r /t 0 /d /a",
        "shutdown /r > /a",
        "Restart-Computer -Comment shutdown /a",
        "powershell -enc $text",
        // `Remove-Item C:\\x -Recurse`
        "powershell -nop -enc UgBlAG0AbwB2AGUALQBJAHQAZQBtACAAQwA6AFwAeAAgAC0AUgBlAGMAdQByAHMAZQA=",
        "Write-Host -WhatIf (Get-Item (gci | % { Stop-Service x }))",
        "Remove-Item C:\\x -Recurse #\u{FEFF}# -WhatIf",
    ] {
        assert!(powershell::is_destructive(text), "{text:?}");
    }
}

/// The same keys under other names and in another order.
#[test]
fn key_combinations_by_what_they_press() {
    use partnerit_patterns::gui::keys_are_dangerous;
    for keys in ["alt+F4", "Alt+f04", "ctrl+alt+Delete", "alt+ctrl+delete", "control+alt+del", "alt+control+Del", "win+l", "super+L", "Return win+L"] {
        assert!(keys_are_dangerous(keys), "{keys}");
    }
    for keys in ["alt+Tab", "F4", "ctrl+Delete", "win+r", "shift+l", "l", "ctrl+shift+Esc", "alt+F5"] {
        assert!(!keys_are_dangerous(keys), "{keys}");
    }
}
