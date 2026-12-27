//! The VNC layer of the driver (`tmux_vnc_*` tools on the host, the password question answered by a script file in
//! place of the window, the SSH layer's tunnels for `via`) and `vnc-cases`: the tools against the local TigerVNC test
//! container (`tests/vnc`, direct on loopback) and the tunnel container (`tests/vnc-ssh`, VNC only on the container's
//! own loopback, reached through an SSH forward), through the host's tool calls, with two conversations. Test code
//! only.
//!
//! Every case is a named check in `<state>/summary.json` (`checks`, `ok`); the steps with their results are in
//! `<state>/vnc-cases.json`; the screenshots under `<state>/frames/` (the containers' desktops only). The audit log and
//! the files of the state directory are checked afterwards by `tests/e2e_vnc_assert.py`.

use super::rdp::{approval_of, blend, conversation, err_kind, files_containing, label_pixels, mark, sockets, Cases};
use super::ssh::Ssh;
use super::{start_app_with, usage, write_summary, App, Opts, R};
use partnerit_approvals::script::Rule;
use partnerit_approvals::PanelDecision::{Approve, Cancel};
use partnerit_desktop_tools::grid::{LABEL_RGBA, LINE_RGBA};
use partnerit_vnc::Secret;
use partnerit_vnc_tools::{PasswordAnswer, PasswordFuture, PasswordRequest, VncManager, VncResponder, VncSettings};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The terminal of the containers' session (an xterm at the top left, 100x30 characters).
const TERMINAL_XY: (i64, i64) = (300, 200);

/// Answers the password question: queued answers first (a wrong password for one case), then the script file's
/// password; `cancel` cancels. Keeps what was asked, never the answers.
struct ScriptAnswers {
    password: String,
    next: Mutex<VecDeque<String>>,
    asked: Mutex<Vec<String>>,
}

impl VncResponder for ScriptAnswers {
    fn password(&self, req: PasswordRequest) -> PasswordFuture {
        self.asked.lock().unwrap().push(format!("{:?} for {}{}", req.kind, req.target, req.via.as_deref().map(|v| format!(" via {v}")).unwrap_or_default()));
        let a = self.next.lock().unwrap().pop_front().unwrap_or_else(|| self.password.clone());
        let a = if a.is_empty() || a == "cancel" { PasswordAnswer::Cancel } else { PasswordAnswer::Password(Secret::new(a)) };
        Box::pin(async move { a })
    }
}

pub(crate) struct Vnc {
    pub(crate) mgr: Arc<VncManager>,
    script: Arc<ScriptAnswers>,
}

impl Vnc {
    /// The VNC layer; with `ssh`, the tunnels of `via` go through its `SshManager`.
    pub(crate) fn start(script: &Path, app: &App, ssh: Option<&Ssh>) -> R<Vnc> {
        let v: Value = serde_json::from_slice(&std::fs::read(script)?)?;
        let script = Arc::new(ScriptAnswers { password: v["password"].as_str().unwrap_or_default().to_string(), next: Mutex::new(VecDeque::new()), asked: Mutex::new(Vec::new()) });
        let settings = VncSettings { user_id: Some("user-test-driver".into()), ..VncSettings::default() };
        let mgr = VncManager::new(app.audit.clone(), script.clone(), settings);
        mgr.set_approvals(app.approvals.clone());
        mgr.set_incident_sink(app.incidents.clone());
        // SSH tunnels exist on Unix only (`partnerit_vnc_tools::Tunnels` for `SshManager`, job-8vg.26).
        #[cfg(unix)]
        if let Some(s) = ssh {
            mgr.set_tunnels(s.mgr.clone());
        }
        #[cfg(not(unix))]
        let _ = ssh;
        partnerit_vnc_tools::register_tools(app.host.registry(), &mgr).map_err(|e| format!("register the vnc tools: {e:?}"))?;
        Ok(Vnc { mgr, script })
    }

    fn asked(&self) -> Vec<String> {
        self.script.asked.lock().unwrap().clone()
    }

    /// Ends every session and reports what is left.
    pub(crate) async fn finish(self) -> Value {
        let ended = self.mgr.end_all("ended", "test driver finished").await;
        let tasks = wait_no_tasks(Duration::from_secs(15)).await;
        json!({"ended": ended, "asked": self.asked(), "live_session_tasks": tasks})
    }
}

async fn wait_no_tasks(max: Duration) -> usize {
    let start = Instant::now();
    loop {
        let n = partnerit_vnc::live_session_tasks();
        if n == 0 || start.elapsed() > max {
            return n;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn wait_sockets(base: usize) -> usize {
    let start = Instant::now();
    while sockets() > base && start.elapsed() < Duration::from_secs(15) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    sockets()
}

/// What the tunnel's local end `local` is (job-rrg.3): whether it is a Unix socket of this user with mode 0600 in a
/// directory of this user with mode 0700, and the inodes of the listening TCP sockets held by the processes started
/// as the tunnel's master ([`control_argument`]), with the number of such processes.
#[cfg(unix)]
fn tunnel_end(local: &str) -> (bool, Value) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let path = Path::new(local);
    let me = std::fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(u32::MAX);
    let sock = std::fs::symlink_metadata(path).ok();
    let dir = path.parent().and_then(|d| std::fs::metadata(d).ok());
    let private_socket = path.is_absolute()
        && sock.as_ref().is_some_and(|m| m.file_type().is_socket() && m.uid() == me && m.mode() & 0o777 == 0o600)
        && dir.as_ref().is_some_and(|m| m.uid() == me && m.mode() & 0o777 == 0o700);
    let (procs, tcp) = tcp_listeners_of_processes_with_argument(&control_argument(local));
    (
        private_socket && procs == 1 && tcp.is_empty(),
        json!({"local": local, "socket_mode": sock.map(|m| format!("{:o}", m.mode() & 0o7777)), "dir_mode": dir.map(|m| format!("{:o}", m.mode() & 0o7777)), "ssh_processes": procs, "ssh_tcp_listeners": tcp}),
    )
}

/// The test driver runs on Linux only (job-8vg.26); on Windows the check fails with a reason.
#[cfg(not(unix))]
fn tunnel_end(local: &str) -> (bool, Value) {
    (false, json!({"local": local, "error": "not supported on Windows"}))
}

/// The argument that only the `ssh` of the tunnel with the local end `local` has: its control socket, beside the local end. The
/// forward itself is added over that socket, so it is in no argument of the process that stays.
fn control_argument(local: &str) -> String {
    format!("ControlPath={}", Path::new(local).with_extension("ctl").display())
}

/// The processes started with the argument `arg` and the listening TCP sockets (`/proc/net/tcp`, `/proc/net/tcp6`,
/// state 0A) they hold, by inode.
fn tcp_listeners_of_processes_with_argument(arg: &str) -> (usize, Vec<String>) {
    let listening: Vec<String> = ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .flat_map(|f| std::fs::read_to_string(f).unwrap_or_default().lines().skip(1).map(str::to_string).collect::<Vec<_>>())
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() > 9 && f[3] == "0A").then(|| f[9].to_string())
        })
        .collect();
    let mut procs = 0;
    let mut held = Vec::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let dir = e.path();
        if !std::fs::read(dir.join("cmdline")).is_ok_and(|c| c.split(|b| *b == 0).any(|a| a == arg.as_bytes())) {
            continue;
        }
        procs += 1;
        for fd in std::fs::read_dir(dir.join("fd")).into_iter().flatten().flatten() {
            if let Ok(t) = std::fs::read_link(fd.path()) {
                if let Some(i) = t.to_string_lossy().strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) {
                    if listening.iter().any(|l| l == i) {
                        held.push(i.to_string());
                    }
                }
            }
        }
    }
    (procs, held)
}

/// One test container.
struct Container {
    name: String,
}

impl Container {
    async fn docker(&self, args: Vec<String>) -> (i32, String) {
        let fut = tokio::process::Command::new("docker").args(&args).stdin(Stdio::null()).kill_on_drop(true).output();
        match tokio::time::timeout(Duration::from_secs(30), fut).await {
            Ok(Ok(out)) => {
                let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
                s.push_str(&String::from_utf8_lossy(&out.stderr));
                (out.status.code().unwrap_or(-1), s)
            }
            Ok(Err(e)) => (-1, e.to_string()),
            Err(_) => (-1, "docker exec timed out".into()),
        }
    }

    /// A shell script in the container, as root or as the session's user on display :1.
    async fn exec(&self, user: bool, script: &str) -> (i32, String) {
        let mut args: Vec<String> = vec!["exec".into()];
        if user {
            for a in ["-u", "tester", "-e", "DISPLAY=:1", "-e", "HOME=/home/tester"] {
                args.push(a.into());
            }
        }
        args.extend([self.name.clone(), "sh".into(), "-c".into(), script.to_string()]);
        self.docker(args).await
    }

    async fn root(&self, script: &str) -> String {
        self.exec(false, script).await.1
    }

    async fn button_presses(&self) -> usize {
        self.root("grep -c RawButtonPress /tmp/partnerit-vnc/xi2.log 2>/dev/null").await.trim().parse().unwrap_or(0)
    }

    async fn file_until(&self, path: &str, max: Duration, want: impl Fn(&str) -> bool) -> String {
        let start = Instant::now();
        loop {
            let t = self.root(&format!("cat {path} 2>/dev/null")).await;
            if want(&t) || start.elapsed() > max {
                return t;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
}

/// Types `line` into the terminal (a click on it first) until the file it writes holds `want`; up to three attempts.
async fn type_until(k: &mut Cases<'_>, c: &Container, step: &str, conv: &partnerit_identity::ConversationId, line: &str, path: &str, want: &str) -> String {
    let mut got = String::new();
    for attempt in 0..3 {
        let a = json!({"x": TERMINAL_XY.0, "y": TERMINAL_XY.1});
        let t = json!({"text": line});
        k.call(&format!("{step}-focus-{attempt}"), conv, "tmux_vnc_click", a).await;
        k.call(&format!("{step}-{attempt}"), conv, "tmux_vnc_type", t).await;
        got = c.file_until(path, Duration::from_secs(4), |t| t.trim() == want).await;
        if got.trim() == want {
            break;
        }
    }
    got.trim().to_string()
}

/// A visibly fake GitHub-style token for the VNC cases, assembled at run time (the assert script assembles the same).
fn fake_token() -> String {
    ["gh", "p_", &"FaKeVnCcAsE0".repeat(3)].concat()
}

pub(crate) async fn cmd_vnc_cases(o: Opts) -> R<()> {
    let script = o.vnc_script.clone().unwrap_or_else(|| usage());
    let port = o.vnc_port.unwrap_or_else(|| usage());
    let none_port = o.vnc_none_port.unwrap_or_else(|| usage());
    let direct = Container { name: o.vnc_container.clone().unwrap_or_else(|| usage()) };
    let tunnel_c = Container { name: o.vnc_ssh_container.clone().unwrap_or_else(|| usage()) };
    let ssh_target = o.ssh_target.clone().unwrap_or_else(|| usage());
    let ssh_port = o.ssh_port.unwrap_or_else(|| usage());
    let ssh_script = o.ssh_script.clone().unwrap_or_else(|| usage());
    if !direct.name.starts_with("partnerit-") || !tunnel_c.name.starts_with("partnerit-") {
        return Err("the test containers' names must start with partnerit-".into());
    }
    let rules = vec![Rule::new("partnerit-cancel", Some(Cancel)), Rule::new("partnerit-approve", Some(Approve))];
    let app = start_app_with(&o.state, rules, Some(Duration::from_secs(180)))?;
    let ssh = Ssh::start(&o, &ssh_script, &app).await?;
    let vnc = Vnc::start(&script, &app, Some(&ssh))?;
    let frames = o.state.join("frames");
    std::fs::create_dir_all(&frames)?;
    let (c1, c2) = (conversation("first"), conversation("second"));
    let token = fake_token();
    let mut k = Cases { app: &app, shot_tool: "tmux_vnc_screenshot", hide: token.clone(), steps: Vec::new(), checks: Vec::new(), frames, shots: 0 };
    let _ = direct.root("true").await;
    let _ = tunnel_c.root("true").await;
    let base_sockets = sockets();

    // ---- a direct connection to an address that is not loopback (the owner's decision 5 of 2026-12-15, job-w646.5):
    // the direct container's address on docker's bridge, through this core, reported as not encrypted. Until then such
    // an address without `via` was refused (`unencrypted_refused`).
    let bridge = direct.root("hostname -i").await.split_whitespace().next().unwrap_or_default().to_string();
    let a = k.call("direct-not-loopback", &c1, "tmux_vnc_connect", json!({"host": bridge, "port": 5901})).await;
    let a_name = a["session"].as_str().unwrap_or_default().to_string();
    let d = k.call("direct-not-loopback-end", &c1, "tmux_vnc_disconnect", json!({"session": a_name})).await;
    k.check(
        "connect: a non-loopback address without `via` connects directly through the core, says it is not encrypted and points at `via`",
        !bridge.is_empty() && a["route"] == "direct (not encrypted)" && a["encrypted"] == false && a["facts"].to_string().contains("NOT encrypted") && a["facts"].to_string().contains("via") && d.get("error").is_none() && vnc.mgr.list().is_empty(),
        json!({"bridge": bridge, "connect": a, "disconnect": d}),
    );

    // ---- a wrong password
    vnc.script.next.lock().unwrap().push_back("wrong-fake-vnc-pw".into());
    let v = k.call("wrong-password", &c1, "tmux_vnc_connect", json!({"host": "127.0.0.1", "port": port})).await;
    k.check(
        "connect: a wrong password is reported as an authentication failure; no session is left",
        err_kind(&v) == "authentication_failed" && vnc.mgr.list().is_empty(),
        v.clone(),
    );

    // ---- connect
    let v = k.call("connect", &c1, "tmux_vnc_connect", json!({"host": "127.0.0.1", "port": port})).await;
    let name = v["session"].as_str().unwrap_or_default().to_string();
    k.check(
        "connect: the scripted password; desktop size, VNC authentication, password_truncated, direct route",
        !name.is_empty() && v["desktop"] == "1024x768" && v["security"] == "VNC authentication" && v["password_truncated"] == true && v["route"] == "direct (loopback)" && v["encrypted"] == false,
        v.clone(),
    );
    let n = k.call("connect-no-auth", &c1, "tmux_vnc_connect", json!({"host": "127.0.0.1", "port": none_port, "name": "ai-vnc-noauth"})).await;
    let asked_before = vnc.asked().len();
    let facts = n["facts"].to_string();
    k.check(
        "connect: a server without authentication is reported as such",
        n["security"] == "None" && facts.contains("asked for no password") && n.get("password_truncated").is_none(),
        json!({"security": n["security"], "facts": n["facts"], "asked": asked_before}),
    );
    k.call("disconnect-no-auth", &c1, "tmux_vnc_disconnect", json!({"session": "ai-vnc-noauth"})).await;
    let v = k.call("status", &c1, "tmux_vnc_status", json!({})).await;
    k.check("status: READY, agent in control", v["state"] == "READY" && v["control"] == "agent" && v["session"] == name.as_str(), v.clone());

    // ---- screenshots and the grid
    let clean = k.screenshot("screenshot-clean", &c1, json!({"grid": false})).await;
    let grid = k.screenshot("screenshot-grid", &c1, json!({})).await;
    if let (Some(c), Some(g)) = (&clean, &grid) {
        k.check("screenshot: the PNG size is the desktop's", (c.w, c.h, g.w, g.h) == (1024, 768, 1024, 768), json!({"clean": [c.w, c.h], "grid": [g.w, g.h]}));
        let mut line = Vec::new();
        for y in (13..768).filter(|y| y % 100 != 0) {
            line.push((100, y));
            line.push((700, y));
        }
        for x in (13..1024).filter(|x| x % 100 != 0) {
            line.push((x, 300));
        }
        let mut label = label_pixels(102, 12, "100");
        label.extend(label_pixels(702, 12, "700"));
        label.extend(label_pixels(2, 298, "300"));
        label.extend(label_pixels(2, 698, "700"));
        let ok = |pts: &[(u32, u32)], col: [u8; 4]| pts.iter().filter(|(x, y)| g.at(*x, *y) == blend(c.at(*x, *y), col)).count();
        let (l_ok, b_ok) = (ok(&line, LINE_RGBA), ok(&label, LABEL_RGBA));
        let off: Vec<(u32, u32)> = (0..2000).map(|i| (13 + (i * 37) % 1000, 20 + (i * 53) % 730)).filter(|(x, y)| x % 100 > 20 && y % 100 > 20).collect();
        let same = off.iter().filter(|(x, y)| g.at(*x, *y) == c.at(*x, *y)).count();
        k.check(
            "screenshot: grid lines and labels at the ported positions",
            l_ok * 100 >= line.len() * 97 && b_ok * 100 >= label.len() * 97 && same * 100 >= off.len() * 97,
            json!({"line_pixels": [l_ok, line.len()], "label_pixels": [b_ok, label.len()], "unchanged_off_grid": [same, off.len()]}),
        );
    }
    let cut = k.screenshot("screenshot-region", &c1, json!({"region": {"x": 150, "y": 250, "width": 200, "height": 100}})).await;
    k.check("screenshot: a region at full resolution", cut.as_ref().is_some_and(|r| (r.w, r.h) == (200, 100)), json!(cut.as_ref().map(|r| [r.w, r.h])));

    // ---- click, typing and keys
    let before = direct.button_presses().await;
    let v = k.call("click", &c1, "tmux_vnc_click", json!({"x": 400, "y": 300, "label": "terminal"})).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    let after = direct.button_presses().await;
    let (_, loc) = direct.exec(true, "xdotool getmouselocation").await;
    k.check("click: lands at the grid coordinates", err_kind(&v).is_empty() && after > before && loc.contains("x:400 y:300"), json!({"presses": [before, after], "pointer": loc.trim()}));
    let typed = mark("typed");
    let got = type_until(&mut k, &direct, "type", &c1, &format!("echo {typed} > /tmp/partnerit-vnc/typed.txt\n"), "/tmp/partnerit-vnc/typed.txt", &typed).await;
    k.check("type: the text arrives in the desktop's terminal", got == typed, json!(got));
    let keys = mark("keys");
    k.call("keys-junk", &c1, "tmux_vnc_type", json!({"text": "echo combo-junk"})).await;
    k.call("keys-ctrl-u", &c1, "tmux_vnc_key", json!({"keys": ["ctrl+u"]})).await;
    k.call("keys-line", &c1, "tmux_vnc_type", json!({"text": format!("echo {keys} > /tmp/partnerit-vnc/keys.txt")})).await;
    let v = k.call("keys-return", &c1, "tmux_vnc_key", json!({"keys": ["Return"]})).await;
    let got = direct.file_until("/tmp/partnerit-vnc/keys.txt", Duration::from_secs(5), |t| t.trim() == keys).await;
    k.check("key: combinations arrive (ctrl+u cleared the line, Return ran it)", got.trim() == keys && v["keys"] == json!(["Return"]), json!(got.trim()));
    let v = k.call("key-unknown", &c1, "tmux_vnc_key", json!({"keys": ["XF86AudioMute"]})).await;
    k.check("key: a name outside the list is refused", err_kind(&v) == "usage", v.clone());
    let v = k.call("key-alt-f4", &c1, "tmux_vnc_key", json!({"keys": ["alt+F4"]})).await;
    let l = k.call("click-label", &c1, "tmux_vnc_click", json!({"x": 400, "y": 300, "label": "Uninstall"})).await;
    k.check("key and label: alt+F4 and a destructive click label are held for approval", err_kind(&v) == "held_for_approval" && v["exit_code"] == 6 && err_kind(&l) == "held_for_approval", json!({"key": v, "label": l["error"]}));

    // ---- a destructive typed line: Cancel sends nothing, Approve sends it once
    let cancel_line = "rm -rf /tmp/partnerit-vnc/partnerit-cancel-dir; echo x >> /tmp/partnerit-vnc/held-cancel.txt\n";
    let v = k.call("held-cancel", &c1, "tmux_vnc_type", json!({"text": cancel_line})).await;
    let ic = approval_of(&v);
    let held_ok = err_kind(&v) == "held_for_approval";
    let w = k.call("held-cancel-wait", &c1, "approval_wait", json!({"approval": ic, "timeout_s": 30})).await;
    let r = k.call("held-cancel-repeat", &c1, "tmux_vnc_type", json!({"text": cancel_line, "approval": ic})).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let (code, _) = direct.exec(false, "test -e /tmp/partnerit-vnc/held-cancel.txt").await;
    k.check("type: a destructive line is held; Cancel sends nothing", held_ok && err_kind(&r) == "approval_not_valid" && code != 0, json!({"held": v, "wait": w, "repeat": r}));
    let approve_line = "rm -rf /tmp/partnerit-vnc/partnerit-approve-dir; echo x >> /tmp/partnerit-vnc/held-approve.txt\n";
    let v = k.call("held-approve", &c1, "tmux_vnc_type", json!({"text": approve_line})).await;
    let ia = approval_of(&v);
    let w = k.call("held-approve-wait", &c1, "approval_wait", json!({"approval": ia, "timeout_s": 30})).await;
    let r1 = k.call("held-approve-repeat", &c1, "tmux_vnc_type", json!({"text": approve_line, "approval": ia})).await;
    let r2 = k.call("held-approve-second-use", &c1, "tmux_vnc_type", json!({"text": approve_line, "approval": ia})).await;
    let got = direct.file_until("/tmp/partnerit-vnc/held-approve.txt", Duration::from_secs(5), |t| t.lines().count() >= 1).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let got = direct.root("cat /tmp/partnerit-vnc/held-approve.txt 2>/dev/null").await.max(got);
    k.check(
        "type: Approve sends the held line exactly once",
        err_kind(&v) == "held_for_approval" && err_kind(&r1).is_empty() && r1["typed_characters"].as_u64().is_some() && err_kind(&r2) == "approval_not_valid" && got.lines().count() == 1,
        json!({"wait": w, "repeat": r1, "second": r2, "file_lines": got.lines().count()}),
    );
    let ps = k.call("held-powershell", &c1, "tmux_vnc_type", json!({"text": "Stop-Service partnerit-cancel\n"})).await;
    k.check("type: a destructive PowerShell line is held too (both shells are checked)", err_kind(&ps) == "held_for_approval", ps.clone());

    // ---- secrets
    let incidents_before = std::fs::read_to_string(o.state.join("incidents.jsonl")).unwrap_or_default().lines().count();
    let v = k.call("secret-type", &c1, "tmux_vnc_type", json!({"text": format!("echo {token}\n")})).await;
    let l = k.call("secret-label", &c1, "tmux_vnc_click", json!({"x": 400, "y": 300, "label": format!("token {token}")})).await;
    let b = k.call("secret-bare", &c1, "tmux_vnc_type", json!({"text": token.clone()})).await;
    let incidents_after = std::fs::read_to_string(o.state.join("incidents.jsonl")).unwrap_or_default().lines().count();
    k.check(
        "secret: typed in a command and given as a click label with a note, refused when nothing else is typed; one incident each",
        [&v, &l].iter().all(|x| err_kind(x).is_empty() && x["notes"].to_string().contains("recorded as an incident"))
            && err_kind(&b) == "blocked_secret" && b["exit_code"] == 6 && b["rule"].as_str().is_some()
            && incidents_after == incidents_before + 3,
        json!({"type": v["notes"], "label": l["notes"], "bare": b["rule"], "incidents": [incidents_before, incidents_after]}),
    );

    // ---- a second conversation
    let v = k.call("second-screenshot", &c2, "tmux_vnc_screenshot", json!({})).await;
    let t = k.call("second-type", &c2, "tmux_vnc_type", json!({"text": "echo no"})).await;
    let s = k.call("second-status", &c2, "tmux_vnc_status", json!({})).await;
    k.check(
        "lease: the second conversation is refused (held by another agent); nothing is sent",
        [&v, &t, &s].iter().all(|x| err_kind(x) == "held_by_other_conversation" && x["exit_code"] == 10),
        json!({"screenshot": v["message"], "type": t["error"], "status": s["error"]}),
    );

    // ---- pause and resume
    let p = k.call("pause", &c1, "tmux_vnc_pause", json!({})).await;
    let t = k.call("paused-type", &c1, "tmux_vnc_type", json!({"text": "echo paused"})).await;
    let c = k.call("paused-click", &c1, "tmux_vnc_click", json!({"x": 400, "y": 300})).await;
    let ky = k.call("paused-key", &c1, "tmux_vnc_key", json!({"keys": ["Return"]})).await;
    let r = k.call("paused-resume-by-agent", &c1, "tmux_vnc_resume", json!({})).await;
    let s = k.call("paused-status", &c1, "tmux_vnc_status", json!({})).await;
    k.check(
        "pause: input refused, the agent cannot resume, the state shows it",
        p["state"] == "PAUSED" && [&t, &c, &ky].iter().all(|x| err_kind(x) == "paused" && x["exit_code"] == 4) && err_kind(&r) == "paused_by_user" && s["state"] == "PAUSED" && s["control"] == "user",
        json!({"type": t["message"], "resume": r["message"], "status": s["state"]}),
    );
    let resumed = vnc.mgr.resume_by_user(&name);
    let rm = mark("resumed");
    let got = type_until(&mut k, &direct, "resumed-type", &c1, &format!("echo {rm} > /tmp/partnerit-vnc/resumed.txt\n"), "/tmp/partnerit-vnc/resumed.txt", &rm).await;
    k.check("resume: the user's resume restores input", resumed && got == rm, json!(got));

    // ---- disconnect and end_all
    let v = k.call("disconnect", &c1, "tmux_vnc_disconnect", json!({})).await;
    let tasks = wait_no_tasks(Duration::from_secs(15)).await;
    let socks = wait_sockets(base_sockets).await;
    let s = k.call("sessions-after-disconnect", &c1, "tmux_vnc_sessions", json!({})).await;
    k.check(
        "disconnect: no task, no socket, no session left",
        v["state"] == "DISCONNECTED" && tasks == 0 && socks <= base_sockets && s["sessions"].as_array().is_some_and(Vec::is_empty),
        json!({"tasks": tasks, "sockets": [socks, base_sockets]}),
    );
    let v = k.call("connect-again", &c1, "tmux_vnc_connect", json!({"host": "127.0.0.1", "port": port})).await;
    let again = v["session"].as_str().is_some();
    let ended = vnc.mgr.end_all("ended", "vnc-cases end_all").await;
    let tasks = wait_no_tasks(Duration::from_secs(15)).await;
    let socks = wait_sockets(base_sockets).await;
    k.check("end_all: ends the session; no task, no socket left", again && ended == 1 && tasks == 0 && socks <= base_sockets, json!({"ended": ended, "tasks": tasks, "sockets": [socks, base_sockets]}));

    // ---- through an SSH tunnel
    let via = json!({"target": ssh_target, "port": ssh_port});
    let vnc_asked = vnc.asked().len();
    let v = k.call("tunnel-connect", &c1, "tmux_vnc_connect", json!({"display": 1, "via": via})).await;
    let tname = v["session"].as_str().unwrap_or_default().to_string();
    let ssh_asked = ssh.asked();
    let local = v["tunnel"]["local"].as_str().unwrap_or_default().to_string();
    k.check(
        "tunnel: the host key and the SSH password through the scripted window, then the VNC password; the route is the tunnel",
        !tname.is_empty() && ssh_asked.contains(&"host_key_unknown") && ssh_asked.contains(&"password") && vnc.asked().len() == vnc_asked + 1
            && v["route"].as_str().unwrap_or("").starts_with("ssh tunnel through") && v["encrypted"] == true && v["security"] == "VNC authentication"
            && v["tunnel"]["host_fingerprints"].as_array().is_some_and(|a| !a.is_empty()) && v["target"] == "localhost:5901",
        json!({"result": v, "ssh_asked": ssh_asked}),
    );
    let (private_end, end_facts) = tunnel_end(&local);
    k.check("tunnel: the local end is a 0600 Unix socket in the private 0700 directory, and ssh holds no TCP listener", private_end, end_facts);
    let fw = ssh.mgr.forwards();
    k.check(
        "tunnel: the forward is listed by forwards(), not as an SSH session",
        fw.len() == 1 && fw[0].name == tname && ssh.mgr.list().is_empty(),
        json!({"forwards": fw.iter().map(|f| json!({"name": f.name, "local": f.local, "remote": f.remote, "target": f.target})).collect::<Vec<_>>(), "sessions": ssh.mgr.list().len()}),
    );
    let shot = k.screenshot("tunnel-screenshot", &c1, json!({})).await;
    k.check("tunnel: a screenshot through the tunnel", shot.as_ref().is_some_and(|r| (r.w, r.h) == (1024, 768)), json!(shot.as_ref().map(|r| [r.w, r.h])));
    let tm = mark("tunnel");
    let got = type_until(&mut k, &tunnel_c, "tunnel-type", &c1, &format!("echo {tm} > /tmp/partnerit-vnc/tunnel.txt\n"), "/tmp/partnerit-vnc/tunnel.txt", &tm).await;
    k.check("tunnel: typed text arrives on the remote desktop", got == tm, json!(got));
    let v = k.call("tunnel-disconnect", &c1, "tmux_vnc_disconnect", json!({})).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let socket_left = Path::new(&local).exists();
    let (procs, _) = tcp_listeners_of_processes_with_argument(&control_argument(&local));
    let terms = ssh.terminals().await;
    let tasks = wait_no_tasks(Duration::from_secs(15)).await;
    k.check(
        "tunnel: after disconnect the ssh process and the socket are gone",
        v["state"] == "DISCONNECTED" && !local.is_empty() && !socket_left && procs == 0 && terms == 0 && ssh.mgr.forwards().is_empty() && tasks == 0,
        json!({"result": v["message"], "socket_left": socket_left, "ssh_processes": procs, "terminals": terms, "tasks": tasks}),
    );

    // The SSH end ends: the sshd processes of the session are killed in the tunnel container (OpenSSH 9.8 and later name
    // them `sshd-session: tester`, earlier `sshd: tester`).
    let v = k.call("tunnel-connect-again", &c1, "tmux_vnc_connect", json!({"display": 1, "via": via})).await;
    let again = v["session"].as_str().unwrap_or_default().to_string();
    let local2 = v["tunnel"]["local"].as_str().unwrap_or_default().to_string();
    let killed = tunnel_c.root("for p in $(ps -eo pid,args | awk '$2 ~ /^sshd(-session)?:$/ && $3 ~ /^tester/ {print $1}'); do kill $p; done; echo done").await;
    let start = Instant::now();
    while !vnc.mgr.list().is_empty() && start.elapsed() < Duration::from_secs(20) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let s = k.call("tunnel-status-after-kill", &c1, "tmux_vnc_status", json!({"session": again})).await;
    let terms = ssh.terminals().await;
    let socket_left = local2.is_empty() || Path::new(&local2).exists();
    let msg = s["message"].as_str().unwrap_or("");
    k.check(
        "tunnel: when the SSH end is killed the VNC session ends with a clear reason, and the tool says so",
        !again.is_empty() && vnc.mgr.list().is_empty() && err_kind(&s) == "no_session" && msg.contains("has ended") && msg.contains("SSH tunnel ended") && terms == 0 && !socket_left && ssh.mgr.forwards().is_empty(),
        json!({"killed": killed.trim(), "status": s, "terminals": terms, "socket_left": socket_left}),
    );

    // A wrong SSH password ends cleanly; the VNC password is not asked.
    ssh.answer_next("password", "wrong-fake-ssh-pw");
    let vnc_asked = vnc.asked().len();
    let v = k.call("tunnel-wrong-ssh-password", &c1, "tmux_vnc_connect", json!({"display": 1, "via": via})).await;
    let terms = ssh.terminals().await;
    k.check(
        "tunnel: a wrong SSH password ends cleanly with nothing left, and the VNC password is not asked",
        err_kind(&v) == "forward_failed" && v["reason"] == "authentication_failed" && terms == 0 && ssh.mgr.forwards().is_empty() && vnc.mgr.list().is_empty() && vnc.asked().len() == vnc_asked,
        json!({"result": v, "terminals": terms}),
    );
    let tasks = wait_no_tasks(Duration::from_secs(15)).await;
    let socks = wait_sockets(base_sockets).await;
    k.check("tunnel: no task and no socket left", tasks == 0 && socks <= base_sockets, json!({"tasks": tasks, "sockets": [socks, base_sockets]}));

    let steps = std::mem::take(&mut k.steps);
    std::fs::write(o.state.join("vnc-cases.json"), serde_json::to_vec_pretty(&steps)?)?;
    let mut checks = std::mem::take(&mut k.checks);
    let hits: Vec<String> = ["test-only-fake-vnc-pw", "wrong-fake-vnc-pw", "test-only-fake-ssh-pw", "wrong-fake-ssh-pw"].iter().flat_map(|p| files_containing(&o.state, p)).collect();
    println!("{} no password in any file of the state directory", if hits.is_empty() { "ok  " } else { "FAIL" });
    checks.push(json!({"check": "no password in any file of the state directory", "ok": hits.is_empty(), "detail": hits}));
    let ok = checks.iter().all(|c| c["ok"] == true);
    let vnc_summary = vnc.finish().await;
    let ssh_summary = ssh.finish().await;
    let decided = app.finish_approvals();
    write_summary(
        &o.state,
        &json!({
            "ok": ok, "checks": checks, "conversations": [c1.as_str(), c2.as_str()], "session": name, "tunnel_session": tname,
            "vnc": vnc_summary, "ssh": ssh_summary, "approvals_decided": decided.as_array().map(Vec::len),
        }),
    )?;
    if !ok {
        return Err("some VNC cases failed (see summary.json)".into());
    }
    Ok(())
}
