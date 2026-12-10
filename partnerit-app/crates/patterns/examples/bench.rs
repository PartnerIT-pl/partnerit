//! Throughput of the guard expressions on large texts. Prints MB/s; asserts nothing.
//!
//! Run in the release profile (through the memory cap of the workstation):
//! `scripts/run-limited.sh cargo run --release --manifest-path partnerit-app/Cargo.toml -p partnerit-patterns --example bench`
//!
//! Inputs:
//! - `mixed`: 5 MiB of administrator output (journal lines, access logs, `ps`, `ls`, PowerShell output) with a few
//!   commands carrying made-up credentials from the conformance corpus, placed in the last tenth of the text;
//! - `pathological`: 5 MiB of long lines (64 KiB each) full of near-matches of the secret and destructive expressions
//!   (`PASSWORD=` followed by a forbidden character, `convertto-securestring` without `-asplaintext`, `curl -u` without
//!   a colon, `bearer` with a short value, `rm -` without a target), none of which matches the secret expressions.
//!
//! Measured: the two secret sets (every rule over the whole text, as `expression_matches` does) and all twelve sets.

use std::hint::black_box;
use std::time::Instant;

use partnerit_patterns::upstream::PatternSet;
use partnerit_patterns::{expression_matches, posix, powershell};

const LINES: &[&str] = &[
    "Jan 06 08:01:12 web01 sshd[2211]: Failed password for root from 203.0.113.7 port 52144 ssh2",
    "Jan 06 08:01:20 web01 sshd[2215]: Accepted publickey for fake from 198.51.100.4 port 40022 ssh2: ED25519 SHA256:FaKe0ExAmPlE1q7W9z2X",
    "Jan 06 08:02:00 web01 sudo[2301]:     fake : TTY=pts/0 ; PWD=/home/fake ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx",
    "Jan 06 08:03:00 web01 app[3001]: token refresh succeeded, next refresh in 3600s",
    "Jan 06 08:03:01 web01 app[3001]: GET /api/v1/items?page=2&limit=50 status=200 duration=12ms user=fake",
    "203.0.113.7 - - [06/Jan/2025:08:00:01 +0000] \"GET /index.html HTTP/1.1\" 200 612 \"https://example.test/\" \"Mozilla/5.0 (X11; Linux x86_64)\"",
    "root        1310  0.0  0.1  12345  9876 ?        Ss   Dec01   0:00 /usr/bin/agent --token-file /etc/agent/token --config /etc/agent.yml",
    "-rw-r--r--  1 root root   220 Jan  6 08:00 /etc/ssl/certs/ca-certificates.crt",
    "     Active: active (running) since Mon 2025-01-06 08:00:01 UTC; 2 days ago",
    "Jan 06 08:04:10 db01 postgres[881]: LOG:  checkpoint complete: wrote 123 buffers (0.8%); 0 WAL file(s) added, 0 removed",
    "Jan 06 08:04:11 db01 kernel: [12345.678901] EXT4-fs (sda1): mounted filesystem with ordered data mode. Quota mode: none.",
    "    inet 192.168.122.10/24 brd 192.168.122.255 scope global dynamic eth0",
    "3f2a9c1b7d4e   postgres:16   \"docker-entrypoint.s…\"   2 days ago   Up 2 days   0.0.0.0:5432->5432/tcp   db",
    "Mode                 LastWriteTime         Length Name",
    "-a----        06.01.2025     08:00           1024 zażółć-gęślą-jaźń.txt",
    "Status   Name               DisplayName",
    "Running  WinRM              Windows Remote Management (WS-Management)",
    "Jan 06 08:05:00 web01 app[3001]: api key rotated for tenant 42; cache secret store refreshed",
];

/// Commands with made-up credentials, from `tests/fixtures/corpus-original.json`.
const SECRETS: &[&str] = &[
    "PASSWORD=abc ./x",
    "sshpass -p x ssh h",
    "mysql -u root -psecret",
    "curl -u admin:pass https://x",
    "x --password=abc",
    "$p = ConvertTo-SecureString 'Fk9Q' -AsPlainText -Force",
    "Authorization: Bearer FAKEfakeFAKEfake0123",
];

/// Near-matches: each looks like the start of a secret or destructive expression and stops short of a match.
const NEAR: &[&str] = &[
    "PASSWORD=$X ",
    "TOKEN=*.x ",
    "convertto-securestring $x ",
    "curl -u admin https://x ",
    "bearer short ",
    "-password $x ",
    "net use \\\\h\\s ",
    "rm -i file ",
    "Remove-Item .\\x ",
    "password = $x ",
    "mysql -u root ;",
    "sqlcmd -S h ",
];

const SIZE: usize = 5 << 20;

fn mixed() -> String {
    let mut s = String::with_capacity(SIZE + 256);
    let mut i = 0usize;
    let mut secret = 0usize;
    while s.len() < SIZE {
        if s.len() > SIZE * 9 / 10 && i % 997 == 0 {
            s.push_str(SECRETS[secret % SECRETS.len()]);
            secret += 1;
        } else {
            s.push_str(LINES[(i * 7 + i / 5) % LINES.len()]);
        }
        s.push_str(&format!(" #{i}\n"));
        i += 1;
    }
    s
}

fn pathological() -> String {
    let mut s = String::with_capacity(SIZE + 256);
    let mut i = 0usize;
    let mut line = 0usize;
    while s.len() < SIZE {
        s.push_str(NEAR[i % NEAR.len()]);
        i += 1;
        line += 1;
        if line % 4096 == 0 {
            s.push('\n');
        }
    }
    s
}

fn time<T>(label: &str, text: &str, f: impl Fn(&str) -> T) -> T {
    let mb = text.len() as f64 / 1e6;
    let t = Instant::now();
    let r = black_box(f(black_box(text)));
    let s = t.elapsed().as_secs_f64();
    println!("  {label:<34} {s:>8.3} s  {:>9.1} MB/s", mb / s);
    r
}

fn main() {
    for (name, text) in [("mixed", mixed()), ("pathological", pathological())] {
        println!("{name}: {:.2} MB, {} lines", text.len() as f64 / 1e6, text.lines().count());
        let secret_sets = time("secret sets, every rule", &text, |t| {
            [PatternSet::TmuxSecret, PatternSet::RdpSecret].map(|s| expression_matches(s, t).iter().filter(|&&m| m).count())
        });
        let all = time("all 12 sets, every rule", &text, |t| {
            PatternSet::ALL.iter().map(|&s| expression_matches(s, t).iter().filter(|&&m| m).count()).sum::<usize>()
        });
        let first = time("posix + powershell secret_hit", &text, |t| (posix::secret_hit(t), powershell::secret_hit(t)));
        println!("  matching rules: secret sets {secret_sets:?}, all sets {all}; first secret hits {first:?}");
    }
}
