//! The RDP layer of the driver (`tmux_rdp_*` tools on the host, the connection's questions answered by a script file in
//! place of the window, the stand-in worker of the xrdp container in place of `agent.ps1`) and `rdp-cases`: the tools
//! against the local xrdp test container through the host's tool calls, with two conversations. Test code only.
//!
//! Every case is a named check in `<state>/summary.json` (`checks`, `ok`); the steps with their results are in
//! `<state>/rdp-cases.json`; the screenshots under `<state>/frames/` (the container's desktop only). The audit log and
//! the files of the state directory are checked afterwards by `tests/e2e_rdp_assert.py`.

use super::{new_conversation, start_app_with, usage, write_summary, App, Opts, R};
use partnerit_approvals::script::Rule;
use partnerit_approvals::PanelDecision::{Approve, Cancel};
use partnerit_identity::ConversationId;
use partnerit_lease::Consent;
use partnerit_mcp::CliKind;
use partnerit_rdp::{Secret, TrustAnswer, TrustFuture};
use partnerit_rdp_tools::grid::{Canvas, GLYPH_ADVANCE, GLYPH_WIDTH, DIGITS, LABEL_RGBA, LINE_RGBA};
use partnerit_rdp_tools::{CertificateRequest, PasswordAnswer, PasswordFuture, PasswordRequest, RdpManager, RdpResponder, RdpSettings, StartStep, WorkerStart};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The stand-in's name on the share, and the line typed into the session's terminal to start it (in the background,
/// so the terminal stays free for the typing cases).
const STANDIN_NAME: &str = "standin-worker.sh";
const STANDIN_RUN: &str = "nohup sh ~/thinclient_drives/ai/standin-worker.sh >/dev/null 2>&1 &\n";
/// The terminal of the container's session (an xterm at the top left).
const TERMINAL_XY: (u16, u16) = (300, 200);

/// Answers from the script file: the certificate answer and the password, for every question. Keeps the kinds asked,
/// never the answers.
struct ScriptAnswers {
    certificate: String,
    password: String,
    asked: Mutex<Vec<String>>,
}

impl RdpResponder for ScriptAnswers {
    fn certificate(&self, req: CertificateRequest) -> TrustFuture {
        let changed = req.question.known.is_some();
        self.asked.lock().unwrap().push(if changed { "certificate_changed".into() } else { "certificate_unknown".into() });
        let a = match self.certificate.as_str() {
            "accept" => TrustAnswer::Accept,
            "reject" => TrustAnswer::Reject,
            _ => TrustAnswer::Cancel,
        };
        Box::pin(async move { a })
    }

    fn password(&self, req: PasswordRequest) -> PasswordFuture {
        self.asked.lock().unwrap().push(format!("password for {}", req.account));
        let a = if self.password.is_empty() { PasswordAnswer::Cancel } else { PasswordAnswer::Password(Secret::new(self.password.clone())) };
        Box::pin(async move { a })
    }
}

pub(crate) struct Rdp {
    pub(crate) mgr: Arc<RdpManager>,
    script: Arc<ScriptAnswers>,
    drive_root: PathBuf,
    _dir: tempfile::TempDir,
}

impl Rdp {
    pub(crate) fn start(o: &Opts, script: &Path, app: &App) -> R<Rdp> {
        let v: Value = serde_json::from_slice(&std::fs::read(script)?)?;
        let script = Arc::new(ScriptAnswers {
            certificate: v["certificate"].as_str().unwrap_or("cancel").to_string(),
            password: v["password"].as_str().unwrap_or_default().to_string(),
            asked: Mutex::new(Vec::new()),
        });
        let standin = o.rdp_standin.clone().unwrap_or_else(|| usage());
        let dir = tempfile::Builder::new().prefix("partnerit-r-").tempdir()?;
        let drive_root = dir.path().join("drives");
        let mut settings = RdpSettings::new(&drive_root, dir.path().join("known_hosts"));
        settings.worker = WorkerStart::Custom {
            script_name: STANDIN_NAME.into(),
            script: std::fs::read(standin)?,
            steps: vec![StartStep::Click(TERMINAL_XY.0, TERMINAL_XY.1), StartStep::Keys("ctrl+u".into()), StartStep::Text(STANDIN_RUN.into())],
        };
        settings.user_id = Some("user-test-driver".into());
        let mgr = RdpManager::new(app.audit.clone(), script.clone(), settings);
        mgr.set_approvals(app.approvals.clone());
        mgr.set_incident_sink(app.incidents.clone());
        partnerit_rdp_tools::register_tools(app.host.registry(), &mgr).map_err(|e| format!("register the rdp tools: {e:?}"))?;
        Ok(Rdp { mgr, script, drive_root, _dir: dir })
    }

    fn drive_dirs_left(&self) -> Vec<String> {
        std::fs::read_dir(&self.drive_root).map(|d| d.filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default()
    }

    /// Ends every session and reports what is left.
    pub(crate) async fn finish(self) -> Value {
        let ended = self.mgr.end_all("ended", "test driver finished").await;
        let tasks = wait_no_tasks(Duration::from_secs(15)).await;
        json!({
            "ended": ended, "asked": self.script.asked.lock().unwrap().clone(), "live_session_tasks": tasks,
            "drive_dirs_left": self.drive_dirs_left(),
        })
    }
}

pub(crate) async fn wait_no_tasks(max: Duration) -> usize {
    let start = Instant::now();
    loop {
        let n = partnerit_rdp::live_session_tasks();
        if n == 0 || start.elapsed() > max {
            return n;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

pub(crate) fn sockets() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|d| d.filter_map(Result::ok).filter(|e| std::fs::read_link(e.path()).is_ok_and(|l| l.to_string_lossy().starts_with("socket:"))).count())
        .unwrap_or(0)
}

/// Everything of the container this case looks at.
struct Container {
    name: String,
}

impl Container {
    async fn exec(&self, user: bool, script: &str) -> (i32, String) {
        let mut args: Vec<String> = vec!["exec".into()];
        if user {
            let (_, log) = self.run(vec!["exec".into(), self.name.clone(), "sh".into(), "-c".into(), "tail -n1 /tmp/partnerit-rdp/session.log 2>/dev/null".into()]).await;
            let display = log.split_whitespace().find_map(|w| w.strip_prefix("DISPLAY=")).unwrap_or(":10").to_string();
            for a in ["-u", "tester", "-e", &format!("DISPLAY={display}"), "-e", "XAUTHORITY=/home/tester/.Xauthority", "-e", "HOME=/home/tester"] {
                args.push(a.to_string());
            }
        }
        args.extend([self.name.clone(), "sh".into(), "-c".into(), script.to_string()]);
        self.run(args).await
    }

    async fn run(&self, args: Vec<String>) -> (i32, String) {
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

    async fn root(&self, script: &str) -> String {
        self.exec(false, script).await.1
    }

    async fn button_presses(&self) -> usize {
        self.root("grep -c RawButtonPress /tmp/partnerit-rdp/xi2.log 2>/dev/null").await.trim().parse().unwrap_or(0)
    }

    /// The content of a file, polled until `want` says yes or `max` passes.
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

/// The recorded tool calls and checks of a case run (shared with `vnc.rs`).
pub(crate) struct Cases<'a> {
    pub(crate) app: &'a App,
    /// The screenshot tool (`tmux_rdp_screenshot` or `tmux_vnc_screenshot`).
    pub(crate) shot_tool: &'static str,
    /// The fake token: masked in the recorded steps, so that no file of the case holds it.
    pub(crate) hide: String,
    pub(crate) steps: Vec<Value>,
    pub(crate) checks: Vec<Value>,
    pub(crate) frames: PathBuf,
    pub(crate) shots: usize,
}

impl Cases<'_> {
    /// One tool call through the host, recorded as a step; returns the parsed result, whether it is an error and the
    /// images the result carried.
    pub(crate) async fn call_full(&mut self, step: &str, conv: &ConversationId, tool: &str, args: Value) -> (Value, bool, Vec<partnerit_mcp::ToolImage>) {
        let ((text, is_error), images) = partnerit_mcp::collect_images(self.app.host.call_tool_direct(conv, CliKind::Claude, tool, args.as_object().cloned())).await;
        let result: Value = partnerit_mcp::pending::parse(&text).unwrap_or(Value::String(text));
        let recorded = json!({
            "step": step, "conversation": conv.as_str(), "tool": tool, "arguments": args, "is_error": is_error, "result": result,
            "images": images.iter().map(|i| json!({"mime_type": i.mime_type, "bytes": i.data.len()})).collect::<Vec<_>>(),
        });
        let masked = recorded.to_string().replace(&self.hide, "<fake token>");
        self.steps.push(serde_json::from_str(&masked).unwrap_or(recorded));
        (result, is_error, images)
    }

    pub(crate) async fn call(&mut self, step: &str, conv: &ConversationId, tool: &str, args: Value) -> Value {
        self.call_full(step, conv, tool, args).await.0
    }

    pub(crate) fn check(&mut self, name: &str, ok: bool, detail: Value) -> bool {
        println!("{} {name}", if ok { "ok  " } else { "FAIL" });
        self.checks.push(json!({"check": name, "ok": ok, "detail": detail}));
        ok
    }

    /// A screenshot through the tool, decoded; the PNG is kept under `frames/`.
    pub(crate) async fn screenshot(&mut self, step: &str, conv: &ConversationId, args: Value) -> Option<Rgb> {
        let (v, err, images) = self.call_full(step, conv, self.shot_tool, args).await;
        if err || images.len() != 1 || images[0].mime_type != "image/png" {
            self.check(&format!("{step}: an image block"), false, v);
            return None;
        }
        self.shots += 1;
        let _ = std::fs::write(self.frames.join(format!("{:02}-{step}.png", self.shots)), &images[0].data);
        decode(&images[0].data)
    }
}

pub(crate) fn err_kind(v: &Value) -> &str {
    v["error"].as_str().unwrap_or("")
}

pub(crate) fn approval_of(v: &Value) -> String {
    v["approval"].as_str().unwrap_or("none").to_string()
}

/// An RGB image.
pub(crate) struct Rgb {
    pub(crate) w: u32,
    pub(crate) h: u32,
    px: Vec<u8>,
}

impl Rgb {
    pub(crate) fn at(&self, x: u32, y: u32) -> [u8; 3] {
        let i = ((y * self.w + x) * 3) as usize;
        [self.px[i], self.px[i + 1], self.px[i + 2]]
    }
}

pub(crate) fn decode(png_bytes: &[u8]) -> Option<Rgb> {
    let mut r = png::Decoder::new(std::io::Cursor::new(png_bytes)).read_info().ok()?;
    let mut buf = vec![0; r.output_buffer_size()?];
    let info = r.next_frame(&mut buf).ok()?;
    if info.color_type != png::ColorType::Rgb {
        return None;
    }
    buf.truncate(info.buffer_size());
    Some(Rgb { w: info.width, h: info.height, px: buf })
}

/// `c` blended over `under`, exactly as the grid draws it.
pub(crate) fn blend(under: [u8; 3], c: [u8; 4]) -> [u8; 3] {
    let mut k = Canvas::new(1, 1, vec![under[0], under[1], under[2], 255]).expect("1x1");
    k.blend(0, 0, c);
    let p = k.pixel(0, 0);
    [p[0], p[1], p[2]]
}

/// The pixels of a label as the port draws it: the digits of `text` from `x`, baseline `baseline`.
pub(crate) fn label_pixels(x: u32, baseline: u32, text: &str) -> Vec<(u32, u32)> {
    let top = baseline - 8;
    let mut v = Vec::new();
    for (n, ch) in text.chars().enumerate() {
        let d = ch.to_digit(10).expect("digit") as usize;
        for (row, bits) in DIGITS[d].iter().enumerate() {
            for col in 0..GLYPH_WIDTH {
                if bits & (1 << (GLYPH_WIDTH - 1 - col)) != 0 {
                    v.push((x + n as u32 * GLYPH_ADVANCE + col, top + row as u32));
                }
            }
        }
    }
    v
}

pub(crate) fn conversation(n: &str) -> ConversationId {
    let base = new_conversation(CliKind::Claude);
    ConversationId::native(&format!("{}-{n}", base.as_str())).expect("valid id")
}

/// A visibly fake GitHub-style token, assembled at run time (the assert script assembles the same).
pub(crate) fn fake_token() -> String {
    ["gh", "p_", &"FaKeRdPcAsE0".repeat(3)].concat()
}

pub(crate) fn mark(what: &str) -> String {
    format!("{what}-{}", std::process::id())
}

/// Every file under `dir` whose content contains `needle`.
pub(crate) fn files_containing(dir: &Path, needle: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if std::fs::read(&p).is_ok_and(|b| String::from_utf8_lossy(&b).contains(needle)) {
                found.push(p.display().to_string());
            }
        }
    }
    found
}

pub(crate) async fn cmd_rdp_cases(o: Opts) -> R<()> {
    let script = o.rdp_script.clone().unwrap_or_else(|| usage());
    let host = o.rdp_host.clone().unwrap_or_else(|| usage());
    let port = o.rdp_port.unwrap_or_else(|| usage());
    let account = o.rdp_account.clone().unwrap_or_else(|| usage());
    let container = Container { name: o.rdp_container.clone().unwrap_or_else(|| usage()) };
    if !container.name.starts_with("partnerit-") {
        return Err("the test container's name must start with partnerit-".into());
    }
    let rules = vec![
        Rule::new("partnerit-cancel", Some(Cancel)),
        Rule::new("partnerit-approve", Some(Approve)),
        Rule::new("partnerit-demo", Some(Cancel)),
    ];
    let app = start_app_with(&o.state, rules, Some(Duration::from_secs(180)))?;
    let rdp = Rdp::start(&o, &script, &app)?;
    let frames = o.state.join("frames");
    std::fs::create_dir_all(&frames)?;
    let (c1, c2) = (conversation("first"), conversation("second"));
    let token = fake_token();
    let mut k = Cases { app: &app, shot_tool: "tmux_rdp_screenshot", hide: token.clone(), steps: Vec::new(), checks: Vec::new(), frames, shots: 0 };

    // The baseline after the first docker exec (tokio's process driver opens its own descriptors).
    let _ = container.root("true").await;
    let base_sockets = sockets();

    // ---- connect
    let v = k.call("connect", &c1, "tmux_rdp_connect", json!({"host": host, "port": port, "account": account})).await;
    let name = v["session"].as_str().unwrap_or_default().to_string();
    let fp = v["certificate_fingerprint"].as_str().unwrap_or_default().to_string();
    k.check(
        "connect: scripted certificate answer and password, desktop, fingerprint, worker",
        !name.is_empty() && v["desktop"] == "1280x800" && fp.len() >= 64 && fp.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') && v["worker"] == true,
        v.clone(),
    );
    let asked = rdp.script.asked.lock().unwrap().clone();
    k.check("connect: the certificate question and the password went to the responder", asked.iter().any(|a| a == "certificate_unknown") && asked.iter().any(|a| a.starts_with("password")), json!(asked));
    let drive = rdp.mgr.session(&name).map(|s| s.drive_dir().to_path_buf()).unwrap_or_default();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&drive).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        k.check("connect: a private drive directory (0700)", mode == 0o700, json!({"mode": format!("{mode:o}")}));
    }
    let v = k.call("status", &c1, "tmux_rdp_status", json!({})).await;
    k.check("status: READY with the worker running", v["state"] == "READY" && v["worker"].as_str().unwrap_or("").starts_with("running"), v.clone());

    // ---- screenshots and the grid
    let clean = k.screenshot("screenshot-clean", &c1, json!({"grid": false})).await;
    let grid = k.screenshot("screenshot-grid", &c1, json!({})).await;
    if let (Some(c), Some(g)) = (&clean, &grid) {
        k.check("screenshot: the PNG size is the desktop's", (c.w, c.h, g.w, g.h) == (1280, 800, 1280, 800), json!({"clean": [c.w, c.h], "grid": [g.w, g.h]}));
        let mut line = Vec::new();
        for y in (13..800).filter(|y| y % 100 != 0) {
            line.push((100, y));
            line.push((700, y));
        }
        for x in (13..1280).filter(|x| x % 100 != 0) {
            line.push((x, 300));
        }
        let mut label = label_pixels(102, 12, "100");
        label.extend(label_pixels(702, 12, "700"));
        label.extend(label_pixels(2, 298, "300"));
        // The last line of an 800-pixel desktop is y=700: no line and no label at the image's edge.
        label.extend(label_pixels(2, 698, "700"));
        let ok = |pts: &[(u32, u32)], col: [u8; 4]| pts.iter().filter(|(x, y)| g.at(*x, *y) == blend(c.at(*x, *y), col)).count();
        let (l_ok, b_ok) = (ok(&line, LINE_RGBA), ok(&label, LABEL_RGBA));
        // Off the grid nothing changes (a few pixels may differ between two frames: the cursor blinks).
        let off: Vec<(u32, u32)> = (0..2000).map(|i| (13 + (i * 37) % 1250, 20 + (i * 53) % 760)).filter(|(x, y)| x % 100 > 20 && y % 100 > 20).collect();
        let same = off.iter().filter(|(x, y)| g.at(*x, *y) == c.at(*x, *y)).count();
        k.check(
            "screenshot: grid lines and labels at the ported positions",
            l_ok * 100 >= line.len() * 97 && b_ok * 100 >= label.len() * 97 && same * 100 >= off.len() * 97,
            json!({"line_pixels": [l_ok, line.len()], "label_pixels": [b_ok, label.len()], "unchanged_off_grid": [same, off.len()]}),
        );
    }
    let cut = k.screenshot("screenshot-region", &c1, json!({"region": {"x": 150, "y": 250, "width": 200, "height": 100}})).await;
    k.check("screenshot: a region at full resolution", cut.as_ref().is_some_and(|r| (r.w, r.h) == (200, 100)), json!(cut.as_ref().map(|r| [r.w, r.h])));

    // ---- click at grid coordinates
    let before = container.button_presses().await;
    let v = k.call("click", &c1, "tmux_rdp_click", json!({"x": 400, "y": 300})).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    let after = container.button_presses().await;
    let (_, loc) = container.exec(true, "xdotool getmouselocation").await;
    k.check("click: lands at the grid coordinates", err_kind(&v).is_empty() && after > before && loc.contains("x:400 y:300"), json!({"presses": [before, after], "pointer": loc.trim()}));

    // ---- typing and keys
    let typed = mark("typed");
    let mut got = String::new();
    for attempt in 0..3 {
        k.call(&format!("type-{attempt}"), &c1, "tmux_rdp_type", json!({"text": format!("echo {typed} > /tmp/partnerit-rdp/typed.txt\n")})).await;
        got = container.file_until("/tmp/partnerit-rdp/typed.txt", Duration::from_secs(4), |t| t.trim() == typed).await;
        if got.trim() == typed {
            break;
        }
    }
    k.check("type: the text arrives in the session's terminal", got.trim() == typed, json!(got.trim()));
    let keys = mark("keys");
    k.call("keys-junk", &c1, "tmux_rdp_type", json!({"text": "echo combo-junk"})).await;
    k.call("keys-ctrl-u", &c1, "tmux_rdp_key", json!({"keys": ["ctrl+u"]})).await;
    k.call("keys-line", &c1, "tmux_rdp_type", json!({"text": format!("echo {keys} > /tmp/partnerit-rdp/keys.txt")})).await;
    let v = k.call("keys-return", &c1, "tmux_rdp_key", json!({"keys": ["Return"]})).await;
    let got = container.file_until("/tmp/partnerit-rdp/keys.txt", Duration::from_secs(5), |t| t.trim() == keys).await;
    k.check("key: combinations arrive (ctrl+u cleared the line, Return ran it)", got.trim() == keys && v["keys"] == json!(["Return"]), json!(got.trim()));
    let v = k.call("key-unknown", &c1, "tmux_rdp_key", json!({"keys": ["XF86AudioMute"]})).await;
    k.check("key: a name outside the list is refused", err_kind(&v) == "usage", v.clone());
    let v = k.call("key-alt-f4", &c1, "tmux_rdp_key", json!({"keys": ["alt+F4"]})).await;
    k.check("key: alt+F4 is held for approval", err_kind(&v) == "held_for_approval" && v["exit_code"] == 6, v.clone());

    // ---- a destructive typed line: Cancel sends nothing, Approve sends it once
    let cancel_line = "echo stop-service partnerit-cancel >> /tmp/partnerit-rdp/held-cancel.txt\n";
    let v = k.call("held-cancel", &c1, "tmux_rdp_type", json!({"text": cancel_line})).await;
    let ic = approval_of(&v);
    let held_ok = err_kind(&v) == "held_for_approval";
    let w = k.call("held-cancel-wait", &c1, "approval_wait", json!({"approval": ic, "timeout_s": 30})).await;
    let r = k.call("held-cancel-repeat", &c1, "tmux_rdp_type", json!({"text": cancel_line, "approval": ic})).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let (code, _) = container.exec(false, "test -e /tmp/partnerit-rdp/held-cancel.txt").await;
    k.check("type: a destructive line is held; Cancel sends nothing", held_ok && err_kind(&r) == "approval_not_valid" && code != 0, json!({"held": v, "wait": w, "repeat": r}));
    let approve_line = "echo stop-service partnerit-approve >> /tmp/partnerit-rdp/held-approve.txt\n";
    let v = k.call("held-approve", &c1, "tmux_rdp_type", json!({"text": approve_line})).await;
    let ia = approval_of(&v);
    let w = k.call("held-approve-wait", &c1, "approval_wait", json!({"approval": ia, "timeout_s": 30})).await;
    let r1 = k.call("held-approve-repeat", &c1, "tmux_rdp_type", json!({"text": approve_line, "approval": ia})).await;
    let r2 = k.call("held-approve-second-use", &c1, "tmux_rdp_type", json!({"text": approve_line, "approval": ia})).await;
    let got = container.file_until("/tmp/partnerit-rdp/held-approve.txt", Duration::from_secs(5), |t| t.lines().count() >= 1).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let got = container.root("cat /tmp/partnerit-rdp/held-approve.txt 2>/dev/null").await.max(got);
    k.check(
        "type: Approve sends the held line exactly once",
        err_kind(&v) == "held_for_approval" && err_kind(&r1).is_empty() && r1["typed_characters"].as_u64().is_some() && err_kind(&r2) == "approval_not_valid" && got.lines().count() == 1,
        json!({"wait": w, "repeat": r1, "second": r2, "file_lines": got.lines().count()}),
    );

    // ---- secrets
    let v = k.call("secret-type", &c1, "tmux_rdp_type", json!({"text": format!("echo {token}")})).await;
    let e = k.call("secret-exec", &c1, "tmux_rdp_exec", json!({"command": format!("Write-Output {token}")})).await;
    let b = k.call("secret-bare", &c1, "tmux_rdp_type", json!({"text": token.clone()})).await;
    // The text was typed, so it stands on the terminal's line: taken away, or the next line typed would follow it.
    k.call("secret-clear", &c1, "tmux_rdp_key", json!({"keys": ["ctrl+u"]})).await;
    let p = k.call("secret-put", &c1, "tmux_rdp_put", json!({"file": "x.txt", "content": format!("token={token}\n")})).await;
    k.check(
        "secret: a command with one is typed and run with a note, and the result has no value",
        [&v, &e].iter().all(|x| err_kind(x).is_empty() && x["notes"].to_string().contains("recorded as an incident") && !x.to_string().contains(&token)),
        json!({"type": v["notes"], "exec": e["notes"]}),
    );
    k.check(
        "secret: refused by rule when nothing else is typed (it can be a password field) and in a file's content",
        [&b, &p].iter().all(|x| err_kind(x) == "blocked_secret" && x["exit_code"] == 6) && b["rule"].as_str().is_some(),
        json!({"bare": b["rule"], "put": p["error"]}),
    );

    // ---- the worker: exec, redaction, log, a held exec, time limit, a busy worker
    let em = mark("exec");
    let v = k.call("exec", &c1, "tmux_rdp_exec", json!({"command": format!("echo {em}; sh -c 'exit 3'"), "timeout_s": 30})).await;
    k.check("exec: output and exit status through the worker", v["exit_code"] == 3 && v["output"].as_str().unwrap_or("").contains(&em), v.clone());
    let (head, tail) = token.split_at(3);
    let v = k.call("exec-secret-output", &c1, "tmux_rdp_exec", json!({"command": format!("printf '%s%s\\n' '{head}' '{tail}'"), "timeout_s": 30})).await;
    let out = v["output"].as_str().unwrap_or("");
    k.check("exec: a result with a fake secret is redacted", err_kind(&v).is_empty() && !out.contains(&token) && out.contains("[REDACTED"), v.clone());
    let v = k.call("log", &c1, "tmux_rdp_log", json!({"lines": 100})).await;
    let entries = v["entries"].as_str().unwrap_or("");
    k.check("log: the PowerShell log holds this conversation's commands, redacted", entries.contains(&format!("PS> echo {em}")) && entries.contains("rc=3") && !entries.contains(&token), v.clone());
    let v = k.call("exec-held", &c1, "tmux_rdp_exec", json!({"command": "Stop-Service partnerit-demo", "timeout_s": 30})).await;
    let ih = approval_of(&v);
    let on_drive = files_containing(&drive, "Stop-Service");
    k.check("exec: a destructive command is held before anything with it is written to the drive", err_kind(&v) == "held_for_approval" && on_drive.is_empty(), json!({"result": v, "files_with_the_command": on_drive}));
    k.call("exec-held-wait", &c1, "approval_wait", json!({"approval": ih, "timeout_s": 30})).await;

    let v = k.call("exec-timeout", &c1, "tmux_rdp_exec", json!({"command": "sleep 15; echo A-done", "timeout_s": 9})).await;
    let job_a = v["job"].as_str().unwrap_or_default().to_string();
    k.check(
        "exec: a time limit is reported as the original does (still running)",
        err_kind(&v) == "timeout" && v["exit_code"] == 5 && v["message"].as_str().unwrap_or("").contains("still running"),
        v.clone(),
    );
    let v = k.call("exec-busy", &c1, "tmux_rdp_exec", json!({"command": "echo B > /tmp/partnerit-rdp/b-ran.txt", "timeout_s": 3})).await;
    let job_b = v["job"].as_str().unwrap_or_default().to_string();
    let left_in_queue = std::fs::read_dir(drive.join("queue")).map(|d| d.filter_map(Result::ok).any(|e| e.file_name().to_string_lossy().starts_with(&job_b))).unwrap_or(true);
    let busy_note = v["notes"].to_string().contains("busy with job");
    let start = Instant::now();
    while !drive.join(format!("{job_a}.done")).exists() && start.elapsed() < Duration::from_secs(30) {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    tokio::time::sleep(Duration::from_secs(7)).await;
    let (b_ran, _) = container.exec(false, "test -e /tmp/partnerit-rdp/b-ran.txt").await;
    k.check(
        "exec: a busy worker does not take a second job; it is removed at its time limit and never runs",
        err_kind(&v) == "timeout" && busy_note && v["message"].as_str().unwrap_or("").contains("did not take the job") && b_ran != 0 && !drive.join(format!("{job_b}.out")).exists() && !left_in_queue,
        json!({"result": v, "b_ran_exit": b_ran}),
    );
    let v = k.call("read-late-output", &c1, "tmux_rdp_read", json!({"file": format!("{job_a}.out")})).await;
    k.check("read: the late output of the timed-out job", v["content"].as_str().unwrap_or("").contains("A-done"), v.clone());

    // ---- files
    let pm = mark("put");
    let v = k.call("put", &c1, "tmux_rdp_put", json!({"file": "notes.txt", "content": format!("hello {pm}\n")})).await;
    let e = k.call("put-transform", &c1, "tmux_rdp_exec", json!({"command": "tr a-z A-Z < $HOME/thinclient_drives/ai/notes.txt > $HOME/thinclient_drives/ai/upper.txt", "timeout_s": 30})).await;
    let r = k.call("read", &c1, "tmux_rdp_read", json!({"file": "upper.txt"})).await;
    k.check("put/read: a round trip through the session", err_kind(&v).is_empty() && e["exit_code"] == 0 && r["content"].as_str().unwrap_or("").contains(&pm.to_uppercase()), json!({"put": v, "read": r}));
    let a = k.call("read-escape", &c1, "tmux_rdp_read", json!({"file": "../known_hosts"})).await;
    let b = k.call("read-path", &c1, "tmux_rdp_read", json!({"file": "queue/x.job"})).await;
    let c = k.call("put-escape", &c1, "tmux_rdp_put", json!({"file": "../evil.txt", "content": "x"})).await;
    let d = k.call("put-protocol-file", &c1, "tmux_rdp_put", json!({"file": "agent.gen", "content": "stop"})).await;
    k.check(
        "put/read: a path escape and a protocol file are refused",
        [&a, &b, &c, &d].iter().all(|x| err_kind(x) == "usage") && !drive.parent().unwrap_or(&drive).join("evil.txt").exists(),
        json!([a["message"], b["message"], c["message"], d["message"]]),
    );

    // ---- a second conversation
    let v = k.call("second-screenshot", &c2, "tmux_rdp_screenshot", json!({})).await;
    let t = k.call("second-type", &c2, "tmux_rdp_type", json!({"text": "echo no"})).await;
    k.check(
        "lease: the second conversation is told the session is held by another agent",
        err_kind(&v) == "held_by_other_conversation" && v["exit_code"] == 10 && v["message"].as_str().unwrap_or("").contains("There is no twin session in RDP") && err_kind(&t) == "held_by_other_conversation",
        v.clone(),
    );
    let prev = rdp.mgr.takeover(&name, &c2, Consent::Granted);
    let s2 = k.call("second-status-after-takeover", &c2, "tmux_rdp_status", json!({})).await;
    let r = k.call("second-read-first-job", &c2, "tmux_rdp_read", json!({"file": format!("{job_a}.out")})).await;
    let lost = k.call("first-after-takeover", &c1, "tmux_rdp_screenshot", json!({})).await;
    k.check(
        "takeover: the user's takeover moves the session; the first conversation is told it LOST it; job files stay private",
        matches!(prev, Ok(Some(ref p)) if *p == c1) && s2["lease"] == "this conversation" && err_kind(&r) == "not_owner" && r["exit_code"] == 10 && lost["message"].as_str().unwrap_or("").contains("LOST"),
        json!({"status": s2, "read": r, "first": lost}),
    );
    k.call("second-release", &c2, "tmux_rdp_release", json!({})).await;
    let v = k.call("first-takes-back", &c1, "tmux_rdp_move", json!({"x": 10, "y": 10})).await;
    k.check("lease: after a release the first conversation takes the session back with the original's warning", err_kind(&v).is_empty() && v["notes"].to_string().contains("ITS results"), v.clone());

    // ---- pause and resume
    let p = k.call("pause", &c1, "tmux_rdp_pause", json!({})).await;
    let t = k.call("paused-type", &c1, "tmux_rdp_type", json!({"text": "echo paused"})).await;
    let e = k.call("paused-exec", &c1, "tmux_rdp_exec", json!({"command": "echo paused"})).await;
    let c = k.call("paused-click", &c1, "tmux_rdp_click", json!({"x": 400, "y": 300})).await;
    let r = k.call("paused-resume-by-agent", &c1, "tmux_rdp_resume", json!({})).await;
    let s = k.call("paused-status", &c1, "tmux_rdp_status", json!({})).await;
    k.check(
        "pause: input and exec refused, the agent cannot resume, the state shows it",
        p["state"] == "PAUSED" && [&t, &e, &c].iter().all(|x| err_kind(x) == "paused" && x["exit_code"] == 4) && err_kind(&r) == "paused_by_user" && s["state"] == "PAUSED" && s["control"] == "user",
        json!({"type": t["message"], "resume": r["message"], "status": s["state"]}),
    );
    let resumed = rdp.mgr.resume_by_user(&name);
    let rm = mark("resumed");
    k.call("resumed-type", &c1, "tmux_rdp_type", json!({"text": format!("echo {rm} > /tmp/partnerit-rdp/resumed.txt\n")})).await;
    let got = container.file_until("/tmp/partnerit-rdp/resumed.txt", Duration::from_secs(5), |t| t.trim() == rm).await;
    k.check("resume: the user's resume restores input", resumed && got.trim() == rm, json!(got.trim()));

    // ---- disconnect and end_all
    let v = k.call("disconnect", &c1, "tmux_rdp_disconnect", json!({})).await;
    let tasks = wait_no_tasks(Duration::from_secs(15)).await;
    let start = Instant::now();
    while sockets() > base_sockets && start.elapsed() < Duration::from_secs(15) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let s = k.call("sessions-after-disconnect", &c1, "tmux_rdp_sessions", json!({})).await;
    k.check(
        "disconnect: no task, no socket, no session directory left",
        v["state"] == "DISCONNECTED" && tasks == 0 && sockets() <= base_sockets && !drive.exists() && s["sessions"].as_array().is_some_and(Vec::is_empty),
        json!({"tasks": tasks, "sockets": [sockets(), base_sockets], "drive_exists": drive.exists()}),
    );
    let v = k.call("connect-again", &c1, "tmux_rdp_connect", json!({"host": host, "port": port, "account": account})).await;
    let again = v["session"].as_str().is_some();
    let ended = rdp.mgr.end_all("ended", "rdp-cases end_all").await;
    let tasks = wait_no_tasks(Duration::from_secs(15)).await;
    let start = Instant::now();
    while sockets() > base_sockets && start.elapsed() < Duration::from_secs(15) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let left = rdp.drive_dirs_left();
    k.check(
        "end_all: ends the session; no task, no socket, no session directory left",
        again && ended == 1 && tasks == 0 && sockets() <= base_sockets && left.is_empty(),
        json!({"ended": ended, "tasks": tasks, "sockets": [sockets(), base_sockets], "dirs": left}),
    );

    let steps = std::mem::take(&mut k.steps);
    std::fs::write(o.state.join("rdp-cases.json"), serde_json::to_vec_pretty(&steps)?)?;
    let checks = std::mem::take(&mut k.checks);
    let ok = checks.iter().all(|c| c["ok"] == true);
    let rdp_summary = rdp.finish().await;
    let decided = app.finish_approvals();
    write_summary(
        &o.state,
        &json!({
            "ok": ok, "checks": checks, "conversations": [c1.as_str(), c2.as_str()], "session": name, "rdp": rdp_summary,
            "approvals_decided": decided.as_array().map(Vec::len),
        }),
    )?;
    if !ok {
        return Err("some RDP cases failed (see summary.json)".into());
    }
    Ok(())
}
