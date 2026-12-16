//! Throughput of redaction on ordinary administrator output (journal lines, access logs, `ps`, `ls`, `systemctl`,
//! configuration with a few secrets). Prints MB/s. The target (20 MB/s, whole text and stream) is asserted in a
//! release build only (`cargo test --release -p partnerit-secrets --test speed -- --nocapture`); a debug build prints the
//! number and checks nothing about it.

use std::time::Instant;

use partnerit_secrets::{RedactionContext, StreamRedactor};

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
    "  password: Fk9Q-EXAMPLE-YAML",
    "Jan 06 08:05:00 web01 app[3001]: api key rotated for tenant 42; cache secret store refreshed",
];

fn log_text(bytes: usize) -> String {
    let mut s = String::with_capacity(bytes + 256);
    let mut i = 0usize;
    while s.len() < bytes {
        // Vary the lines a little so they are not one repeated block.
        s.push_str(LINES[(i * 7 + i / 5) % LINES.len()]);
        s.push_str(&format!(" #{i}\n"));
        i += 1;
    }
    s
}

#[test]
fn redaction_speed_on_log_text() {
    let release = !cfg!(debug_assertions);
    let size = if release { 64 << 20 } else { 4 << 20 };
    let text = log_text(size);
    let mb = text.len() as f64 / 1e6;

    let mut ctx = RedactionContext::new();
    let t = Instant::now();
    let r = ctx.redact(&text);
    let whole = mb / t.elapsed().as_secs_f64();
    assert!(!r.hits.is_empty());

    let mut s = StreamRedactor::new(RedactionContext::new());
    let t = Instant::now();
    let mut out = 0;
    for chunk in text.as_bytes().chunks(4096) {
        out += s.push(chunk).bytes.len();
    }
    out += s.finish().bytes.len();
    let streamed = mb / t.elapsed().as_secs_f64();
    // A stream runs our own rules only, so it is compared with those.
    assert_eq!(out, RedactionContext::new().redact_own_rules(&text).text.len());

    println!(
        "redaction speed ({} build, {:.1} MB of log text, {} secrets): whole text {:.1} MB/s, stream in 4 KiB chunks {:.1} MB/s",
        if release { "release" } else { "debug" },
        mb,
        r.hits.len(),
        whole,
        streamed
    );
    if release {
        assert!(whole >= 20.0, "whole-text redaction {whole:.1} MB/s is below 20 MB/s");
        assert!(streamed >= 20.0, "stream redaction {streamed:.1} MB/s is below 20 MB/s");
    }
}

/// What decoding costs (release build only, printed): ordinary output and certificates have nothing to decode, JSON in JSON
/// strings is scanned twice.
#[test]
fn decoding_speed() {
    if cfg!(debug_assertions) {
        return;
    }
    let log = log_text(8 << 20);
    let json = format!("{{\"log\":{}}}\n", serde_json::to_string(&log).unwrap());
    let line = "MIIFazCCA1OgAwIBAgIUFaKe0ExAmPlE1q7W9z2XFaKe0ExAmPlE1q7W9z2XFaKe";
    let certificate = format!("-----BEGIN CERTIFICATE-----\n{}-----END CERTIFICATE-----\n", format!("{line}\n").repeat(24));
    let certificates = format!("    client-certificate-data: {}\n{certificate}", line.repeat(30)).repeat(2000);
    let texts = [("plain", log.into_bytes()), ("in a JSON string", json.into_bytes()), ("certificates", certificates.into_bytes())];
    for (name, text) in texts {
        partnerit_secrets::scan_bytes(&text[..1 << 20]);
        let t = Instant::now();
        let hits = partnerit_secrets::scan_bytes(&text).len();
        println!("decoding speed, {name}: {:.1} MB/s, {hits} hits", text.len() as f64 / 1e6 / t.elapsed().as_secs_f64());
    }
}
