use super::*;
use crate::{command_secret, CommandShell};

/// The text without its `⟦⟧` and the places they marked.
fn marked(text: &str) -> (String, Vec<Range<usize>>) {
    let (mut out, mut places, mut start) = (String::new(), Vec::new(), 0);
    for c in text.chars() {
        match c {
            '⟦' => start = out.len(),
            '⟧' => places.push(start..out.len()),
            c => out.push(c),
        }
    }
    (out, places)
}

fn found(text: &str) -> Vec<(&'static str, Range<usize>)> {
    crate::scan(text).iter().map(|h| (h.rule().id(), h.range())).collect()
}

/// Every form is refused in both shells, with exactly the marked places.
#[test]
fn passwords_in_commands_are_found_at_their_place() {
    let mut failures = Vec::new();
    for case in [
        // The reader of standard input.
        "echo ⟦Fk9Q-EXAMPLE⟧ | sudo -S id",
        "echo '⟦Fk9Q EXAMPLE⟧' | sudo -S -p '' id",
        r#"echo "⟦Fk9Q!$$EX⟧" | sudo -kS apt update && echo done"#,
        r"echo ⟦Fk9Q\!EX⟧ | sudo -S id",
        "echo -n ⟦hunter2⟧|sudo --stdin id",
        "echo ⟦hunter2⟧ 2>/dev/null | LC_ALL=C sudo -u root -S id",
        r"printf '%s\n' ⟦Fk9Q-EXAMPLE⟧ | sudo -S systemctl restart nginx",
        r"printf '⟦Fk9Q-EXAMPLE⟧\n' | sudo -S id",
        r#"printf "%s\n" "⟦Fk9Q%EXAMPLE⟧" | sudo -p '' -S id"#,
        "sudo -S id <<< ⟦Fk9Q-EXAMPLE⟧",
        "sudo -S id <<<'⟦Fk9Q EXAMPLE⟧' && id",
        r"sudo -S id <<< $'⟦Fk9Q-EXAMPLE⟧\n'",
        "cd /srv; echo ⟦Fk9Q-EXAMPLE⟧ | sudo -S make install",
        "x=$(echo ⟦Fk9Q-EXAMPLE⟧ | sudo -S id)",
        "x=`echo ⟦Fk9Q-EXAMPLE⟧ | sudo -S id`",
        "echo start\necho ⟦Fk9Q-EXAMPLE⟧ | sudo -S id\necho end",
        "echo ⟦Fk9Q-EXAMPLE⟧ | \\\n  sudo -S id",
        "echo ⟦Fk9Q-EXAMPLE⟧ |\n  sudo -S id",
        "sudo -S id <<EOF\n⟦Fk9Q-EXAMPLE⟧\nEOF\necho ok",
        "(echo ⟦Fk9Q-EXAMPLE⟧; cat job.sh) | sudo -S bash",
        "echo ⟦Fk9Q-EXAMPLE⟧ | tee /dev/null | sudo -S id",
        "echo ⟦Fk9Q-EXAMPLE⟧ | sudo -S tee /etc/motd",
        // Inside quotes.
        "ssh web01 'echo ⟦Fk9Q-EXAMPLE⟧ | sudo -S id'",
        r#"ssh web01 "echo '⟦Fk9Q EXAMPLE⟧' | sudo -S id" && echo 'done'"#,
        r#"bash -c "echo \"⟦Fk9Q EXAMPLE⟧\" | sudo -S id""#,
        r"ssh web01 'echo '\''⟦Fk9Q EXAMPLE⟧'\'' | sudo -S id'",
        "echo ⟦Fk9Q-EXAMPLE⟧ | ssh web01 'cd /srv && sudo -S id'",
        "echo ⟦Fk9Q-EXAMPLE⟧ | ssh -p 2222 web01 sudo -S id",
        "bash -c 'sudo -S id <<< ⟦Fk9Q-EXAMPLE⟧' && echo 'done'",
        // Other readers.
        "echo ⟦Fk9Q-EXAMPLE⟧ | su -c id",
        "echo ⟦hunter⟧ | su - fake -c 'systemctl status nginx'",
        "echo ⟦Fk9Q-EXAMPLE⟧ | su - fake",
        "su - fake -c id <<< ⟦Fk9Q-EXAMPLE⟧",
        "echo fake:⟦Fk9Q:EXAMPLE⟧ | su -c chpasswd",
        "echo ⟦Fk9Q-EXAMPLE⟧ | passwd --stdin fake",
        r"echo -e '⟦Fk9Q-EXAMPLE⟧\n⟦Fk9Q-EXAMPLE⟧' | passwd fake",
        r"printf '%s\n%s\n' ⟦Fk9Q-EXAMPLE⟧ ⟦Fk9Q-EXAMPLE⟧ | sudo passwd fake",
        "(echo ⟦Fk9Q-EXAMPLE⟧; echo ⟦Fk9Q-EXAMPLE⟧) | smbpasswd -s -a fake",
        "{ echo ⟦Fk9Q-EXAMPLE⟧; echo ⟦Fk9Q-EXAMPLE⟧; } | passwd fake",
        "yes ⟦Fk9Q-EXAMPLE⟧ | passwd fake",
        "echo -n ⟦Fk9Q-EXAMPLE⟧ | cryptsetup luksOpen /dev/sdb1 data -",
        "echo ⟦Fk9Q-EXAMPLE⟧ | docker login -u fake --password-stdin r.example.test",
        "'⟦Fk9Q EXAMPLE⟧' | docker login -u fake --password-stdin",
        "Write-Output '⟦Fk9Q-EXAMPLE⟧' | docker login -u fake --password-stdin",
        "echo ⟦Fk9Q-EXAMPLE⟧ | gpg --batch --passphrase-fd 0 -d a.gpg",
        "echo ⟦Fk9Q-EXAMPLE⟧ | openssl enc -aes-256-cbc -pass stdin -in a -out b",
        "echo ⟦Fk9Q-EXAMPLE⟧ | kinit fake@EXAMPLE.TEST",
        "echo ⟦Fk9Q-EXAMPLE⟧ | gh secret set DEPLOY",
        // Accounts.
        "echo fake:⟦Fk9Q-EXAMPLE⟧ | chpasswd",
        "echo 'root:⟦Fk9Q EXAMPLE⟧' | sudo chpasswd -c SHA512",
        "echo \"$USER:⟦Fk9Q-EXAMPLE⟧\" | sudo chpasswd",
        "echo fake:⟦Fk9Q-EXAMPLE⟧ | sudo -S chpasswd",
        r"printf '⟦Zx8-EXAMPLE⟧\nfake:⟦Fk9Q-EXAMPLE⟧\n' | sudo -S chpasswd",
        r"printf '%s:%s\n' fake ⟦Fk9Q-EXAMPLE⟧ | chpasswd",
        "echo fake:⟦Fk9Q-EXAMPLE⟧ | docker exec -i web chpasswd",
        "chpasswd <<< 'fake:⟦Fk9Q-EXAMPLE⟧'",
        "chpasswd <<'EOF'\nfake:⟦Fk9Q$EXAMPLE⟧\nroot:⟦Zx8-EXAMPLE⟧\nEOF",
        "cat <<EOF | sudo chpasswd\nfake:⟦Fk9Q-EXAMPLE⟧\n$U:$P\nEOF",
        "ssh web01 'chpasswd <<EOF\nfake:⟦Fk9Q-EXAMPLE⟧\nEOF'",
        "echo 'fake:⟦Fk9Q-EXAMPLE⟧:1001:1001::/home/fake:/bin/sh' | newusers",
        // openssl.
        "openssl enc -aes-256-cbc -in a -out b -k ⟦Fk9Q-EXAMPLE⟧",
        "openssl aes-256-cbc -d -in a -k '⟦Fk9Q EXAMPLE⟧'",
        "openssl enc -aes-256-cbc -K ⟦00112233445566778899⟧ -iv 0011",
        "openssl enc -aes-256-cbc -pass pass:⟦Fk9Q-EXAMPLE⟧ -in a",
        r#"openssl pkcs12 -in a.p12 -passin "pass:⟦Fk9Q EXAMPLE⟧" -passout 'pass:⟦Zx8-EXAMPLE⟧'"#,
        "openssl enc -aes-256-cbc \\\n  -k ⟦Fk9Q-EXAMPLE⟧ -in a",
        "openssl passwd -6 -salt ab ⟦Fk9Q-EXAMPLE⟧",
        "useradd -p $(openssl passwd -6 '⟦Fk9Q-EXAMPLE⟧') fake",
        "openssl dgst -sha256 -hmac ⟦Fk9Q-EXAMPLE⟧ a",
        // Windows.
        r"net use \\fs01\share ⟦Fk9Q-EXAMPLE⟧ /user:CORP\fake",
        r"net use Z: \\fs01\share ⟦Fk9Q-EXAMPLE⟧ /persistent:no /user:fake",
        r#"net use * "\\fs01\my share" "⟦Fk9Q EXAMPLE⟧" /user:fake"#,
        r"net use Z: \\fs01\share /user:CORP\fake ⟦Fk9Q-EXAMPLE⟧",
        "net user fake ⟦Fk9Q-EXAMPLE⟧ /add",
        "cmdkey /generic:srv01 /user:fake /pass:⟦Fk9Q-EXAMPLE⟧",
        r"psexec \\srv01 -u CORP\fake -p ⟦Fk9Q-EXAMPLE⟧ cmd",
        r"schtasks /create /tn job /tr a.exe /ru CORP\fake /RP ⟦Fk9Q-EXAMPLE⟧",
        "sqlcmd -S db01 -U fake -P ⟦Fk9Q-EXAMPLE⟧ -Q \"select 1\"",
        "wmic /node:srv01 /user:fake /password:⟦Fk9Q-EXAMPLE⟧ os get caption",
        "winrs -r:srv01 -u:fake -p:⟦Fk9Q-EXAMPLE⟧ hostname",
        "setx DB_PASSWORD ⟦Fk9Q-EXAMPLE⟧ /m",
        r#"reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword /t REG_SZ /d ⟦Fk9Q-EXAMPLE⟧ /f"#,
        "dsadd user CN=fake,DC=example -pwd ⟦Fk9Q-EXAMPLE⟧ -mustchpwd yes",
        "certutil -f -p ⟦Fk9Q-EXAMPLE⟧ -importpfx a.pfx",
        "nssm set job ObjectName fake ⟦Fk9Q-EXAMPLE⟧",
        "([ADSI]'WinNT://srv01/fake').SetPassword('⟦Fk9Q-EXAMPLE⟧')",
        "New-Object System.Net.NetworkCredential('fake', '⟦Fk9Q-EXAMPLE⟧')",
        // Options and arguments of other programs.
        "ldapsearch -x -D cn=admin,dc=example -w ⟦Fk9Q-EXAMPLE⟧ -b dc=example",
        "ldappasswd -D cn=admin -w ⟦Zx8-EXAMPLE⟧ -s ⟦Fk9Q-EXAMPLE⟧ uid=fake",
        "redis-cli -h db01 -a ⟦Fk9Q-EXAMPLE⟧ ping",
        "mongosh -u fake -p ⟦Fk9Q-EXAMPLE⟧ --eval 'db.stats()'",
        "docker login -u fake -p ⟦Fk9Q-EXAMPLE⟧ r.example.test",
        "ipmitool -H bmc01 -U fake -P ⟦Fk9Q-EXAMPLE⟧ chassis status",
        "zip -rP ⟦Fk9Q-EXAMPLE⟧ a.zip d",
        "unzip -P ⟦Fk9Q-EXAMPLE⟧ a.zip",
        "7z x -p⟦Fk9Q-EXAMPLE⟧ a.7z",
        "ssh-keygen -t ed25519 -f k -N '⟦Fk9Q EXAMPLE⟧'",
        "keytool -list -keystore a.jks -storepass ⟦Fk9Q-EXAMPLE⟧ -keypass ⟦Zx8-EXAMPLE⟧",
        "snmpget -v3 -u fake -A ⟦Fk9Q-EXAMPLE⟧ -X ⟦Zx8-EXAMPLE⟧ sw01 sysName.0",
        "xfreerdp /u:fake /p:⟦Fk9Q-EXAMPLE⟧ /v:srv01",
        "htpasswd -b /etc/nginx/users fake ⟦Fk9Q-EXAMPLE⟧",
        "htpasswd -bnBC 10 fake ⟦Fk9Q-EXAMPLE⟧",
        "nmcli dev wifi connect office password ⟦Fk9Q-EXAMPLE⟧",
        "nmcli con mod office wifi-sec.psk ⟦Fk9Q-EXAMPLE⟧",
        "wpa_passphrase office ⟦Fk9Q-EXAMPLE⟧",
        "rabbitmqctl add_user fake ⟦Fk9Q-EXAMPLE⟧",
        "sqlplus -s fake/⟦Fk9Q-EXAMPLE⟧@db01/orcl @a.sql",
        "smbclient //fs01/share -U 'CORP/fake%⟦Fk9Q-EXAMPLE⟧' -c ls",
        "curl -x proxy:3128 -U fake:⟦Fk9Q-EXAMPLE⟧ http://example.test/",
        "mkpasswd -m sha-512 ⟦Fk9Q-EXAMPLE⟧",
        r#"expect -c 'spawn ssh fake@web01; expect "*assword*"; send "⟦Fk9Q-EXAMPLE⟧\r"; interact'"#,
    ] {
        let (text, places) = marked(case);
        let hits = found(&text);
        if hits.iter().map(|h| h.1.clone()).collect::<Vec<_>>() != places {
            failures.push(format!("{case}\n    {:?}", hits.iter().map(|(r, p)| (r, &text[p.clone()])).collect::<Vec<_>>()));
            continue;
        }
        for shell in [CommandShell::Posix, CommandShell::PowerShell] {
            if command_secret(&text, shell).is_none() {
                failures.push(format!("not refused in {shell:?}: {case}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// No literal password: nothing is refused and nothing redacted.
#[test]
fn references_answers_and_data_are_left_alone() {
    let mut failures = Vec::new();
    for text in [
        // Variables, substitutions, templates.
        r#"echo "$PW" | sudo -S id"#,
        "echo $PW | sudo -S id",
        "echo ${PW:-x} | sudo -S id",
        "echo \"$1\" | sudo -S id",
        "echo $(pass show web/sudo) | sudo -S id",
        "echo `pass show web/sudo` | sudo -S id",
        "pass show web/sudo | sudo -S id",
        "echo %PW% | docker login --password-stdin",
        "echo !PW! | docker login --password-stdin",
        "echo $env:PW | docker login --password-stdin",
        "$env:PW | docker login --password-stdin",
        "echo ${{ secrets.REGISTRY }} | docker login -u x --password-stdin",
        "echo '{{ sudo_pw }}' | sudo -S id",
        "echo <password> | sudo -S id",
        "echo '<password>' | sudo -S id",
        "echo PASSWORD | sudo -S id",
        r#"printf '%s\n' "$PW" | sudo -S id"#,
        r#"printf '%s:%s\n' "$U" "$P" | chpasswd"#,
        r#"echo "fake:$PW" | chpasswd"#,
        r#"echo "fake:${PW}" | sudo chpasswd"#,
        r#"ssh web01 "echo '$PW' | sudo -S id""#,
        r#"ssh web01 'echo "$PW" | sudo -S id'"#,
        r#"bash -c "echo \$PW | sudo -S id""#,
        r#"os.system("echo " + pw + " | sudo -S id")"#,
        r#"os.system(f"echo {pw} | sudo -S id")"#,
        r#"os.system("echo '%s' | sudo -S id" % pw)"#,
        "sudo -S id <<< \"$PW\"",
        "sudo -S id <<EOF\n$PW\nEOF",
        "chpasswd <<EOF\nfake:$PW\nEOF",
        "chpasswd <<EOF\nno end of this document: here",
        // A file or a prompt.
        "chpasswd < accounts.txt",
        "cat accounts.txt | sudo chpasswd",
        "sudo -S id < pw.txt",
        "echo hello there | sudo -S id < pw.txt",
        "docker login --password-stdin < pw.txt",
        "passwd fake",
        "passwd --stdin fake < pw.txt",
        // Answers.
        "echo y | sudo -S apt upgrade",
        "yes | sudo -S apt upgrade",
        "echo yes | sudo -S ./setup",
        "echo YES | cryptsetup luksFormat /dev/sdb1 key.bin",
        "echo 1 | sudo -S ./setup",
        "printf 'y\\ny\\n' | sudo -S ./setup",
        r"printf 'n\n' | passwd fake",
        // Data for another program.
        "echo 'net.ipv4.ip_forward=1' | sudo tee -a /etc/sysctl.conf",
        "echo 'net.ipv4.ip_forward=1' | sudo -S tee -a /etc/sysctl.conf",
        "echo 'deb http://d.example.test stable main' | sudo -S tee /etc/apt/sources.list.d/x.list",
        "echo fake-example | sudo tee /etc/hostname",
        "echo 'select 1;' | su - postgres -c psql",
        "echo whoami | su - fake",
        "echo 'systemctl restart nginx' | su - fake",
        r"echo '\l' | su postgres -c 'psql -t'",
        "echo Fk9Q-EXAMPLE | sha256sum",
        "echo Fk9Q-EXAMPLE | grep passwd",
        "echo Fk9Q-EXAMPLE | ssh web01 grep -c passwd /etc/passwd",
        "echo Fk9Q-EXAMPLE | ssh web01 'cat > /etc/passwd'",
        "echo Fk9Q-EXAMPLE; sudo -S id",
        "echo Fk9Q-EXAMPLE || sudo -S id",
        "echo 'user: fake' | passwd -l fake",
        "grep passwd <<< Fk9Q-EXAMPLE",
        "cat <<EOF > chpasswd.txt\nfake:Fk9Q-EXAMPLE\nEOF",
        "echo \"a | sudo -S b\"",
        // openssl without a literal.
        "openssl enc -aes-256-cbc -in a -out b -pass file:/run/pw",
        "openssl enc -aes-256-cbc -in a -out b -pass env:PW",
        "openssl enc -aes-256-cbc -kfile /run/pw -in a",
        "openssl enc -aes-256-cbc -k \"$PW\" -in a",
        "openssl enc -aes-256-cbc -k $(cat /run/pw) -in a",
        "openssl pkcs12 -in a.p12 -passin env:PW -passout \"pass:$OUT\" -nodes",
        "openssl pkcs12 -export -in a -password file:/run/pw -out b",
        "openssl pkcs12 -in a.p12 -passin pass: -nodes -out b",
        "openssl s_client -connect web01:443 -servername web01",
        "openssl rand -hex 32",
        "openssl passwd -6",
        "openssl passwd -6 -stdin < pw.txt",
        "openssl passwd -6 \"$PW\"",
        // Windows.
        r"net use Z: \\fs01\share * /user:fake",
        r"net use Z: \\fs01\share /user:fake *",
        r"net use Z: \\fs01\share /persistent:yes",
        r"net use Z: \\fs01\share %PW% /user:fake",
        r"net use Z: \\fs01\share $env:PW /user:fake",
        r"net use \\fs01\share /delete",
        r"net use Z: \\fs01\share && dir Z:",
        "net use",
        "net user fake * /add",
        "cmdkey /add:srv01 /user:fake /pass",
        r"psexec \\srv01 -u fake cmd",
        "schtasks /create /tn job /ru SYSTEM /rp * /tr a.exe",
        "sqlcmd -S db01 -E -Q \"select 1\"",
        "sqlcmd -S db01 -U fake -P %PW%",
        "setx PATH_TOKEN %TOKEN%",
        "setx JAVA_HOME C:\\jdk",
        "$u.SetPassword($pw)",
        "New-Object System.Net.NetworkCredential($u, $pw)",
        // Options of other programs.
        "ldapsearch -x -D cn=admin -W -b dc=example",
        "ldapsearch -x -D cn=admin -w \"$PW\" -b dc=example",
        "ldapsearch -x -y /run/pw -b dc=example",
        "docker run -p 8080:80 nginx",
        "docker login -u fake r.example.test",
        "docker login -u fake -p $PW",
        "redis-cli -h db01 ping",
        "mongosh -u fake -p --eval 'db.stats()'",
        "ssh-keygen -t ed25519 -N '' -f k",
        "snmpwalk -v2c -c public sw01",
        "htpasswd /etc/nginx/users fake",
        "htpasswd -bn fake \"$PW\"",
        "nmcli -g 802-11-wireless-security.psk connection show office",
        "nmcli --ask dev wifi connect office",
        "sqlplus / as sysdba",
        "sqlplus fake@db01 @/srv/a.sql",
        "curl -U fake http://example.test/",
        "zip -r a.zip docs",
        "7z x a.7z -oout",
        "Package mkpasswd is not installed",
        "the mkpasswd utility generates a random password",
        "openssl passwd creates hashes of a text",
        "aws configure set region eu-central-1",
    ] {
        let hits = found(text);
        if !hits.is_empty() {
            failures.push(format!("{text}\n    {:?}", hits.iter().map(|(r, p)| (r, &text[p.clone()])).collect::<Vec<_>>()));
        }
        for shell in [CommandShell::Posix, CommandShell::PowerShell] {
            // The drivers' own rules read `-password file:x` and `cmdkey … /pass` their way.
            if let Some(s) = command_secret(text, shell).filter(|s| s.rule.starts_with("text.")) {
                failures.push(format!("{shell:?} refuses {text}: {}", s.rule));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// As an agent or a log shows them: behind a prompt, in a history, in `ps`, in files.
#[test]
fn commands_in_texts_are_found() {
    for case in [
        "fake@web01:~$ echo ⟦Fk9Q-EXAMPLE⟧ | sudo -S id\nuid=0(root)\n",
        "  501  2026-12-01 10:00 echo ⟦Fk9Q-EXAMPLE⟧ | sudo -S id\n  502  ls\n",
        "  503  sudo -S id <<< ⟦Fk9Q-EXAMPLE⟧\n",
        "+ echo ⟦Fk9Q-EXAMPLE⟧ | sudo -S id",
        "root  881  0.0  bash -c echo fake:⟦Fk9Q-EXAMPLE⟧ | chpasswd",
        "RUN echo 'root:⟦Fk9Q-EXAMPLE⟧' | chpasswd && apt-get clean",
        "      - run: echo ⟦Fk9Q-EXAMPLE⟧ | docker login -u fake --password-stdin",
        "0 3 * * * echo ⟦Fk9Q-EXAMPLE⟧ | sudo -S /srv/backup.sh",
        "it's done like this: echo '⟦Fk9Q EXAMPLE⟧' | sudo -S id",
        r#"{"command":"echo ⟦Fk9Q-EXAMPLE⟧ | sudo -S id","cwd":"/srv"}"#,
        r#"subprocess.run("echo ⟦Fk9Q-EXAMPLE⟧ | sudo -S id", shell=True)"#,
        "#!/bin/sh\r\necho ⟦Fk9Q-EXAMPLE⟧ | sudo -S id\r\n",
        r"C:\> psexec.exe \\srv01 -u fake -p ⟦Fk9Q-EXAMPLE⟧ cmd",
        r#""C:\Program Files\PsTools\psexec.exe" \\srv01 -u fake -p ⟦Fk9Q-EXAMPLE⟧ cmd"#,
        "zażółć: echo '⟦Fk9Q-żółć⟧' | sudo -S id",
    ] {
        let (text, places) = marked(case);
        assert_eq!(found(&text).into_iter().map(|h| h.1).collect::<Vec<_>>(), places, "{case}");
    }
}

#[test]
fn every_program_has_its_trigger() {
    let names: Vec<&str> = PROGRAMS.iter().flat_map(|p| p.names).chain(SPECIAL).copied().collect();
    assert!(names.iter().all(|n| NAMES.contains(&format!("{n} ").as_str())));
    assert_eq!(names.len() + 1, NAMES.len());
}

/// What is stored and shown of a refused command, and what the next check says of it.
#[test]
fn a_refused_command_shows_its_value_and_stores_none() {
    for case in ["echo ⟦Fk9Q-EXAMPLE-7⟧ | sudo -S id", "echo fake:⟦Fk9Q-EXAMPLE-7⟧ | chpasswd", "openssl enc -aes-256-cbc -k ⟦Fk9Q-EXAMPLE-7⟧ -in a"] {
        let (text, places) = marked(case);
        let s = command_secret(&text, CommandShell::Posix).unwrap();
        assert_eq!(s.range.as_ref(), Some(&places[0]), "{case}");
        let o = crate::Occurrence {
            id: "i".into(),
            who: Default::default(),
            where_: Default::default(),
            at: time::OffsetDateTime::UNIX_EPOCH,
            route: crate::Route::Command,
            origin: crate::Origin::ToolCall { tool: "ssh_run".into(), call_id: "c".into() },
            field: None,
            reached: partnerit_audit::Reached { model: partnerit_audit::Reach::Yes, host: partnerit_audit::Reach::No, disk: partnerit_audit::Reach::No },
        };
        let d = crate::Detected::from_command(&s, &text, None, o);
        let x = d.incident.excerpt.expect("an excerpt");
        assert_eq!(x.text, case.replace("⟦Fk9Q-EXAMPLE-7⟧", "[REDACTED:password:1]"));
        assert_eq!(crate::scan(&x.text), [], "{case}");
        let e = d.evidence.unwrap();
        let v = e.value().unwrap();
        assert_eq!(&e.expose()[v.start..v.end], "Fk9Q-EXAMPLE-7");
        // The same command as the subject of another incident.
        assert_eq!(crate::Subject::new(crate::SubjectKind::Command, &text).unwrap().text, x.text);
    }
}
