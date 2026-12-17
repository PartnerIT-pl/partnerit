//! The web layer of the driver (work package 8.2): the `tmux_web_*` tools on the host, the browser session's questions
//! answered by a script file in place of the window. Test code only.
//!
//! The script file (JSON, kept outside the state and launch directories, so the CLI never sees it):
//!
//! ```json
//! {"origins": {"http://localhost:8701": "allow"}, "certificates": {"https://127.0.0.1:8702": "accept"},
//!  "password": "<visibly fake test password>", "one_time_code": "", "auth_user": "admin",
//!  "auth_password": "<visibly fake>", "ask_user": "done", "downloads": "refuse"}
//! ```
//!
//! An origin or certificate not listed is refused; an empty `password` or `one_time_code` cancels the question; HTTP
//! authentication without `auth_password` is cancelled; `ask_user` is `done` or `declined` (default); downloads are
//! refused unless `keep`; a file chooser is always refused. The kinds of questions asked are kept, never the answers.
//! At the end every web session is ended (`end_all`).

use super::rdp::{approval_of, conversation, err_kind, files_containing, Cases};
use super::{start_app_with, usage, write_summary, App, Opts, R};
use partnerit_approvals::script::Rule;
use partnerit_approvals::PanelDecision::{Approve, Cancel};
use partnerit_web::SecretKind;
use partnerit_web_tools::{
    Answer, AuthAnswer, AuthQuestion, CertificateAnswer, CertificateQuestion, DownloadAnswer, DownloadQuestion, OriginAnswer, OriginQuestion, Secret,
    SecretAnswer, SecretQuestion, UserAnswer, UserRequest, WebManager, WebResponder, WebSettings,
};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(crate) struct ScriptAnswers {
    v: Value,
    pub(crate) asked: Mutex<Vec<String>>,
}

impl ScriptAnswers {
    fn note(&self, s: String) {
        self.asked.lock().unwrap().push(s);
    }
    fn text(&self, key: &str) -> String {
        self.v[key].as_str().unwrap_or_default().to_string()
    }
}

impl WebResponder for ScriptAnswers {
    fn origin(&self, q: OriginQuestion) -> Answer<OriginAnswer> {
        let allow = self.v["origins"][&q.origin] == "allow";
        self.note(format!("origin {}", q.origin));
        Box::pin(async move { if allow { OriginAnswer::Allow } else { OriginAnswer::Refuse } })
    }

    fn certificate(&self, q: CertificateQuestion) -> Answer<CertificateAnswer> {
        let accept = self.v["certificates"][&q.origin] == "accept";
        self.note(format!("certificate {} {} {}", q.origin, if q.known.is_some() { "changed" } else { "unknown" }, q.fingerprint));
        Box::pin(async move { if accept { CertificateAnswer::Accept } else { CertificateAnswer::Refuse } })
    }

    fn secret(&self, q: SecretQuestion) -> Answer<SecretAnswer> {
        let value = match q.kind {
            SecretKind::Password => self.text("password"),
            SecretKind::OneTimeCode => self.text("one_time_code"),
        };
        self.note(format!("{} for {}", q.kind.as_str(), q.origin));
        Box::pin(async move { if value.is_empty() { SecretAnswer::Cancel } else { SecretAnswer::Provide(Secret::new(value)) } })
    }

    fn auth(&self, q: AuthQuestion) -> Answer<AuthAnswer> {
        let (user, password) = (self.text("auth_user"), self.text("auth_password"));
        self.note(format!("http auth for {}", q.origin));
        Box::pin(async move { if password.is_empty() { AuthAnswer::Cancel } else { AuthAnswer::Provide { username: user, password: Secret::new(password) } } })
    }

    fn download(&self, q: DownloadQuestion) -> Answer<DownloadAnswer> {
        let keep = self.v["downloads"] == "keep";
        self.note(format!("download from {}", q.origin));
        Box::pin(async move { if keep { DownloadAnswer::Keep } else { DownloadAnswer::Refuse } })
    }

    fn ask_user(&self, q: UserRequest) -> Answer<UserAnswer> {
        let done = self.v["ask_user"] == "done";
        self.note(format!("ask_user on {}", q.session));
        Box::pin(async move { if done { UserAnswer::Done } else { UserAnswer::Declined } })
    }
}

pub(crate) struct Web {
    pub(crate) mgr: Arc<WebManager>,
    pub(crate) script: Arc<ScriptAnswers>,
    runtime: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Web {
    pub(crate) fn start(script: &Path, app: &App) -> R<Web> {
        let v: Value = serde_json::from_slice(&std::fs::read(script)?)?;
        let script = Arc::new(ScriptAnswers { v, asked: Mutex::new(Vec::new()) });
        let dir = tempfile::Builder::new().prefix("partnerit-w-").tempdir()?;
        let runtime = dir.path().join("web");
        let mut settings = WebSettings::new(&runtime, dir.path().join("known-web-certificates"));
        settings.user_id = Some("user-test-driver".into());
        let mgr = WebManager::new(app.audit.clone(), script.clone(), settings);
        mgr.set_approvals(app.approvals.clone());
        mgr.set_incident_sink(app.incidents.clone());
        partnerit_web_tools::register_tools(app.host.registry(), &mgr).map_err(|e| format!("register the web tools: {e:?}"))?;
        Ok(Web { mgr, script, runtime, _dir: dir })
    }

    /// Ends every session and reports what is left (profiles and download directories).
    pub(crate) async fn finish(self) -> Value {
        let ended = self.mgr.end_all("test driver finished").await;
        let left = |d: &str| std::fs::read_dir(self.runtime.join(d)).map(|d| d.count()).unwrap_or(0);
        json!({
            "ended": ended, "asked": self.script.asked.lock().unwrap().clone(),
            "profiles_left": left("profiles"), "download_dirs_left": left("downloads"),
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// `web-cases`

/// The fake AWS secret access key of the page `/secret` (`tests/web/server.py`), in the format the detector knows.
const SECRET_KEY: &str = "FAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfake";
/// The fake password of the test pages: the answer script gives it, and the pages print it in two hints.
const PASSWORD: &str = "FAKE-password-123";
const PAGE_HINTS: &[&str] = &["Fake account: admin / FAKE-password-123, any code.", "HTTP basic auth (admin / FAKE-password-123)"];

/// The reference of the first element `- <role> "<name>" ... [ref=eN]` of a snapshot's text.
fn reference(snapshot: &str, role: &str, name: &str) -> String {
    let head = format!("- {role} \"{name}\"");
    snapshot
        .lines()
        .map(str::trim_start)
        .find(|l| l.starts_with(&head))
        .and_then(|l| l.rsplit_once("[ref=").map(|(_, r)| r.split(']').next().unwrap_or_default().to_string()))
        .unwrap_or_default()
}

fn text_of(v: &Value) -> String {
    v["text"].as_str().unwrap_or_default().to_string()
}

/// A plain HTTP request to a control endpoint of the test pages; the body of the answer.
async fn control(port: u16, method: &str, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else { return String::new() };
    let _ = s.write_all(format!("{method} {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n").as_bytes()).await;
    let mut out = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out)).await;
    out.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default()
}

fn fingerprint_of(body: &str) -> String {
    serde_json::from_str::<Value>(body).map(|v| v["sha256"].as_str().unwrap_or_default().to_string()).unwrap_or_default()
}

fn incident_count(state: &Path) -> usize {
    std::fs::read_to_string(state.join("incidents.jsonl")).unwrap_or_default().lines().count()
}

pub(crate) async fn cmd_web_cases(o: Opts) -> R<()> {
    let script = o.web_script.clone().unwrap_or_else(|| usage());
    let (http, https) = (o.web_http_port.unwrap_or_else(|| usage()), o.web_https_port.unwrap_or_else(|| usage()));
    // The approval panel's stand-in: the first "Delete" hold is cancelled, the second approved.
    let rules = vec![Rule::new("Delete", Some(Cancel)), Rule::new("Delete", Some(Approve))];
    let app = start_app_with(&o.state, rules, Some(Duration::from_secs(180)))?;
    let web = Web::start(&script, &app)?;
    let frames = o.state.join("frames");
    std::fs::create_dir_all(&frames)?;
    let (c1, c2) = (conversation("first"), conversation("second"));
    let mut k = Cases { app: &app, shot_tool: "tmux_web_screenshot", hide: SECRET_KEY.to_string(), steps: Vec::new(), checks: Vec::new(), frames, shots: 0 };
    let origin = format!("http://127.0.0.1:{http}");
    let cross = format!("http://localhost:{http}");
    let tls = format!("https://127.0.0.1:{https}");
    let refused_origin = "http://localhost:9".to_string();
    let asked = |web: &Web| -> Vec<String> { web.script.asked.lock().unwrap().clone() };

    // ---- open: the site named is allowed; the query and the fragment never reach the audit
    let v = k.call("open", &c1, "tmux_web_open", json!({"url": format!("{origin}/?token=FAKE-query-value#frag"), "purpose": "read the test pages"})).await;
    let name = v["session"].as_str().unwrap_or_default().to_string();
    k.check(
        "open: the session is named after the host and port; the page and its title come back; no question was asked",
        name == format!("ai-web-127-0-0-1-{http}") && v["page"]["title"] == "PartnerIT web test pages" && asked(&web).is_empty(),
        v.clone(),
    );

    // ---- snapshot with references
    let v = k.call("snapshot", &c1, "tmux_web_snapshot", json!({})).await;
    let snap = text_of(&v);
    let redirect = reference(&snap, "link", "redirect to another origin");
    k.check(
        "snapshot: the page as text, with an element reference on each link",
        snap.contains("[ref=") && !redirect.is_empty() && v["elements"].as_u64().unwrap_or(0) > 5,
        json!({"elements": v["elements"], "secret_fields": v["secret_fields"]}),
    );
    let v = k.call("lease-snapshot", &c2, "tmux_web_snapshot", json!({"session": name})).await;
    k.check("lease: another conversation's snapshot is refused while the first holds the session", err_kind(&v) == "held_by_other_conversation" && v["exit_code"] == 10, v.clone());

    // ---- a new origin: asked; allowed by the script for localhost, refused for another
    let v = k.call("click-redirect", &c1, "tmux_web_click", json!({"reference": redirect})).await;
    let w = k.call("wait-redirect", &c1, "tmux_web_wait", json!({"for": "text", "text": "vm-001", "timeout_s": 15})).await;
    let a = asked(&web);
    k.check(
        "origin: a redirect to another origin is asked of the user; the answer allow lets the page load",
        err_kind(&v).is_empty() && w["found"] == true && a == vec![format!("origin {cross}")],
        json!({"click": v, "wait": w["found"], "asked": a}),
    );
    let v = k.call("navigate-refused", &c1, "tmux_web_navigate", json!({"url": format!("{refused_origin}/login")})).await;
    let v2 = k.call("navigate-refused-again", &c1, "tmux_web_navigate", json!({"url": format!("{refused_origin}/login")})).await;
    let n = asked(&web).len();
    k.check(
        "origin: a refused origin is refused, remembered, and not asked again",
        err_kind(&v) == "origin_refused" && err_kind(&v2) == "origin_refused" && n == 2,
        json!({"first": v, "second": v2["error"], "asked": n}),
    );

    // ---- navigation back to the session's own origin; click and typing
    let v = k.call("navigate-login", &c1, "tmux_web_navigate", json!({"url": format!("{origin}/login?next=FAKE-query-value#frag")})).await;
    k.check("navigate: back to the session's origin", err_kind(&v).is_empty() && v["page"]["title"] == "Login", v.clone());
    let snap = text_of(&k.call("snapshot-login", &c1, "tmux_web_snapshot", json!({})).await);
    let (user, pw, otp, sign_in) = (reference(&snap, "textbox", "User"), reference(&snap, "textbox", "Password"), reference(&snap, "textbox", "One-time code"), reference(&snap, "button", "Sign in"));
    let v = k.call("type-user", &c1, "tmux_web_type", json!({"reference": user, "text": "admin"})).await;
    let snap2 = text_of(&k.call("snapshot-typed", &c1, "tmux_web_snapshot", json!({})).await);
    let line = snap2.lines().find(|l| l.contains("\"User\"")).unwrap_or_default().to_string();
    k.check("type: text typed into a field by reference; the snapshot shows it", v["typed_characters"] == 5 && line.contains("value=\"admin\""), json!({"typed": v["typed_characters"], "line": line}));
    k.call("navigate-table-for-back", &c1, "tmux_web_navigate", json!({"url": format!("{origin}/table")})).await;
    let back = k.call("back", &c1, "tmux_web_back", json!({})).await;
    k.check("back: goes to the previous page", err_kind(&back).is_empty() && back["page"]["title"] == "Login", json!({"page": back["page"]}));
    let snap = text_of(&k.call("snapshot-login-2", &c1, "tmux_web_snapshot", json!({})).await);
    let _ = (&snap2, &pw, &otp, &sign_in);
    let (user, pw, otp, sign_in) = (reference(&snap, "textbox", "User"), reference(&snap, "textbox", "Password"), reference(&snap, "textbox", "One-time code"), reference(&snap, "button", "Sign in"));

    // ---- the login: the user's side supplies the password
    k.call("type-user-2", &c1, "tmux_web_type", json!({"reference": user, "text": "admin"})).await;
    let v = k.call("type-password", &c1, "tmux_web_type", json!({"reference": pw, "text": "guess-by-the-agent"})).await;
    k.check(
        "login: typing into a password field is refused, the user is asked, and the answer fills the field (the result says so, without the value)",
        err_kind(&v) == "refused_field" && v["user_answer"] == "provided" && !v.to_string().contains(PASSWORD),
        v.clone(),
    );
    let v = k.call("type-otp", &c1, "tmux_web_type", json!({"reference": otp, "text": "123456"})).await;
    k.check("login: a one-time code field is refused the same way; the user cancelled", err_kind(&v) == "refused_field" && v["user_answer"] == "cancelled", v.clone());
    let snap = text_of(&k.call("snapshot-after-password", &c1, "tmux_web_snapshot", json!({})).await);
    let pwline = snap.lines().find(|l| l.contains("\"Password\"")).unwrap_or_default().to_string();
    k.check("login: the password field's value is not in the snapshot", !pwline.contains("value=") && !pwline.contains("FAKE"), json!({"line": pwline}));
    k.call("click-sign-in", &c1, "tmux_web_click", json!({"reference": sign_in})).await;
    let w = k.call("wait-signed-in", &c1, "tmux_web_wait", json!({"for": "text", "text": "ok", "timeout_s": 15})).await;
    k.check("login: the form signs in with the password the user gave", w["found"] == true && w["page"]["title"] == "Signed in", w.clone());
    let a = asked(&web);
    k.check(
        "login: the questions asked were a password and a one-time code for the origin",
        a.contains(&format!("password for {origin}")) && a.contains(&format!("one-time-code for {origin}")),
        json!(a),
    );

    // ---- a destructive click is held: Cancel sends nothing, Approve sends it once
    k.call("navigate-table", &c1, "tmux_web_navigate", json!({"url": format!("{origin}/table")})).await;
    let snap = text_of(&k.call("snapshot-table", &c1, "tmux_web_snapshot", json!({})).await);
    let del = reference(&snap, "button", "Delete");
    let v = k.call("held-cancel", &c1, "tmux_web_click", json!({"reference": del})).await;
    let ic = approval_of(&v);
    let held_ok = err_kind(&v) == "held_for_approval" && v["origin"] == origin.as_str() && v["element"]["name"] == "Delete";
    let w = k.call("held-cancel-wait", &c1, "approval_wait", json!({"approval": ic, "timeout_s": 30})).await;
    let r = k.call("held-cancel-repeat", &c1, "tmux_web_click", json!({"reference": del, "approval": ic})).await;
    let after = text_of(&k.call("snapshot-after-cancel", &c1, "tmux_web_snapshot", json!({})).await);
    k.check(
        "click: a destructive element is held with its origin and name; Cancel sends nothing",
        held_ok && !err_kind(&r).is_empty() && after.contains("nothing deleted"),
        json!({"held": v, "wait": w, "repeat": r}),
    );
    let v = k.call("held-approve", &c1, "tmux_web_click", json!({"reference": del})).await;
    let ia = approval_of(&v);
    let w = k.call("held-approve-wait", &c1, "approval_wait", json!({"approval": ia, "timeout_s": 30})).await;
    let r1 = k.call("held-approve-repeat", &c1, "tmux_web_click", json!({"reference": del, "approval": ia})).await;
    let mid = text_of(&k.call("snapshot-after-approve", &c1, "tmux_web_snapshot", json!({})).await);
    let del2 = reference(&mid, "button", "Delete");
    let r2 = k.call("held-approve-second-use", &c1, "tmux_web_click", json!({"reference": del2, "approval": ia})).await;
    let end = text_of(&k.call("snapshot-after-second-use", &c1, "tmux_web_snapshot", json!({})).await);
    k.check(
        "click: Approve lets the held click through exactly once; the approval cannot be used again",
        err_kind(&v) == "held_for_approval" && err_kind(&r1).is_empty() && mid.contains("deleted vm-1 trusted=true") && !err_kind(&r2).is_empty() && end.contains("deleted vm-1 ") && !end.contains("deleted vm-2"),
        json!({"wait": w, "repeat": r1, "second": r2}),
    );

    // ---- a page with a fake key: redacted, incident, no picture; a typed secret is an incident
    let before = incident_count(&o.state);
    k.call("navigate-secret", &c1, "tmux_web_navigate", json!({"url": format!("{origin}/secret")})).await;
    let st = text_of(&k.call("snapshot-secret", &c1, "tmux_web_snapshot", json!({})).await);
    let after = incident_count(&o.state);
    k.check(
        "secret: a key on the page is redacted before the model, and an incident is recorded",
        st.contains("[REDACTED:aws-secret-key:") && !st.contains(SECRET_KEY) && after > before,
        json!({"incidents": [before, after]}),
    );
    let v = k.call("screenshot-secret", &c1, "tmux_web_screenshot", json!({})).await;
    k.check("secret: no picture of a page with a secret", err_kind(&v) == "secret_on_page", v.clone());
    k.call("navigate-login-3", &c1, "tmux_web_navigate", json!({"url": format!("{origin}/login")})).await;
    let snap = text_of(&k.call("snapshot-login-3", &c1, "tmux_web_snapshot", json!({})).await);
    let comment = reference(&snap, "textbox", "Comment");
    let before = incident_count(&o.state);
    let v = k.call("type-secret", &c1, "tmux_web_type", json!({"reference": comment, "text": format!("aws_secret_access_key = {SECRET_KEY}")})).await;
    let after = incident_count(&o.state);
    k.check(
        "secret: text with a secret is typed into a plain field, with one incident and a note",
        err_kind(&v).is_empty() && v["notes"].to_string().contains("recorded as an incident") && !v.to_string().contains(SECRET_KEY) && after == before + 1,
        json!({"notes": v["notes"], "incidents": [before, after]}),
    );
    // The page holds the typed secret now and gives no picture; loaded again it has none.
    k.call("navigate-login-4", &c1, "tmux_web_navigate", json!({"url": format!("{origin}/login")})).await;
    let (v, _, images) = k.call_full("screenshot-clean", &c1, "tmux_web_screenshot", json!({})).await;
    k.check(
        "screenshot: a page without a secret gives a PNG, with its password fields covered",
        err_kind(&v).is_empty() && images.len() == 1 && images[0].mime_type == "image/png" && v["masked_fields"].as_u64().unwrap_or(0) >= 2,
        v.clone(),
    );

    // ---- password fields in frames and in shadow DOM
    k.call("navigate-frames", &c1, "tmux_web_navigate", json!({"url": format!("{origin}/frames")})).await;
    let until = Instant::now() + Duration::from_secs(20);
    let (mut v, mut text);
    loop {
        v = k.call("snapshot-frames", &c1, "tmux_web_snapshot", json!({})).await;
        text = text_of(&v);
        if v["secret_fields"].as_u64().unwrap_or(0) >= 8 || Instant::now() > until {
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    k.check(
        "frames: the password and one-time-code fields of the page, of a same-origin frame, of a cross-origin frame, of an open and of a closed shadow root are found (8) and none of their values is shown",
        v["secret_fields"] == 8 && !text.contains("FAKE-") && text.contains("\"Frame code\" one-time-code") && text.contains("\"Closed code\" one-time-code") && text.contains("\"Open shadow password\""),
        json!({"secret_fields": v["secret_fields"]}),
    );
    let mut refused = 0;
    for name in ["Open shadow password", "Closed shadow password", "Frame password"] {
        let r = reference(&text, "textbox", name);
        let v = k.call(&format!("type-frames-{}", name.replace(' ', "-")), &c1, "tmux_web_type", json!({"reference": r, "text": "typed-by-agent"})).await;
        if err_kind(&v) == "refused_field" {
            refused += 1;
        }
    }
    k.check("frames: typing into a password field in a shadow root and in a frame is refused", refused == 3, json!({"refused": refused}));

    // ---- a certificate: unknown, with its fingerprint; remembered; changed
    let fp = fingerprint_of(&control(http, "GET", "/control/cert").await);
    let v = k.call("open-tls", &c1, "tmux_web_open", json!({"url": format!("{tls}/table"), "purpose": "check the TLS panel", "name": "ai-web-tls"})).await;
    let a = asked(&web);
    k.check(
        "certificate: an unknown self-signed certificate is asked of the user with its SHA-256 fingerprint, and accepted",
        err_kind(&v).is_empty() && v["page"]["title"] == "Virtual machines" && !fp.is_empty() && a.contains(&format!("certificate {tls} unknown {fp}")),
        json!({"page": v["page"], "asked": a.last(), "fingerprint": fp}),
    );
    k.call("close-tls", &c1, "tmux_web_close", json!({"session": "ai-web-tls"})).await;
    let n = asked(&web).len();
    let v = k.call("open-tls-again", &c1, "tmux_web_open", json!({"url": format!("{tls}/login"), "purpose": "check the TLS panel again", "name": "ai-web-tls"})).await;
    k.check(
        "certificate: the accepted certificate is remembered for its origin; a new session is not asked",
        err_kind(&v).is_empty() && v["page"]["title"] == "Login" && asked(&web).len() == n,
        json!({"page": v["page"]}),
    );
    k.call("close-tls-2", &c1, "tmux_web_close", json!({"session": "ai-web-tls"})).await;
    let rotated = fingerprint_of(&control(http, "POST", "/control/rotate-cert").await);
    let v = k.call("open-tls-changed", &c1, "tmux_web_open", json!({"url": format!("{tls}/login"), "purpose": "check the changed certificate", "name": "ai-web-tls"})).await;
    let a = asked(&web);
    k.check(
        "certificate: a changed certificate for the same origin is asked again, as changed, with the new fingerprint",
        rotated != fp && !rotated.is_empty() && a.contains(&format!("certificate {tls} changed {rotated}")) && err_kind(&v).is_empty(),
        json!({"asked": a.last(), "new_fingerprint": rotated}),
    );
    k.call("close-tls-3", &c1, "tmux_web_close", json!({"session": "ai-web-tls"})).await;

    // ---- the lease, pause and resume, ask_user
    let sessions = k.call("sessions", &c1, "tmux_web_sessions", json!({})).await;
    let t = k.call("lease-click", &c2, "tmux_web_click", json!({"reference": "e1", "session": name})).await;
    let s = k.call("lease-status", &c2, "tmux_web_status", json!({"session": name})).await;
    k.check(
        "lease: the second conversation's click and status are refused (held by another agent); nothing is sent",
        [&t, &s].iter().all(|x| err_kind(x) == "held_by_other_conversation" && x["exit_code"] == 10) && sessions["sessions"].as_array().is_some_and(|a| a.len() == 1),
        json!({"click": t["error"], "status": s["error"]}),
    );
    let paused = web.mgr.pause_by_user(&name, "user-test-driver").await;
    let sn = k.call("paused-snapshot", &c1, "tmux_web_snapshot", json!({})).await;
    let cl = k.call("paused-click", &c1, "tmux_web_click", json!({"reference": "e1"})).await;
    let ty = k.call("paused-type", &c1, "tmux_web_type", json!({"reference": "e1", "text": "x"})).await;
    let listed = web.mgr.list().iter().find(|s| s.name == name).map(|s| s.state);
    k.check(
        "pause: the user's pause refuses the agent's reads and input; the session shows PAUSED",
        paused && [&sn, &cl, &ty].iter().all(|x| err_kind(x) == "paused") && listed == Some("PAUSED"),
        json!({"snapshot": sn["message"], "state": listed}),
    );
    let resumed = web.mgr.resume_by_user(&name).await;
    let sn = k.call("resumed-snapshot", &c1, "tmux_web_snapshot", json!({})).await;
    k.check("resume: the user's resume restores the agent's access", resumed == Some(0) && err_kind(&sn).is_empty() && text_of(&sn).contains("[ref="), json!({"edited": resumed}));
    let v = k.call("ask-user", &c1, "tmux_web_ask_user", json!({"message": "Please check the panel and confirm.", "timeout_s": 30})).await;
    k.check("ask_user: the call returns when the user gives control back", v["outcome"] == "done", v.clone());

    // ---- close
    let v = k.call("close", &c1, "tmux_web_close", json!({})).await;
    let s = k.call("sessions-after-close", &c1, "tmux_web_sessions", json!({})).await;
    k.check(
        "close: the session ends; none is left",
        err_kind(&v).is_empty() && s["sessions"].as_array().is_some_and(Vec::is_empty) && web.mgr.list().is_empty(),
        json!({"close": v, "sessions": s["sessions"]}),
    );
    let v = k.call("snapshot-after-close", &c1, "tmux_web_snapshot", json!({"session": name})).await;
    k.check("close: a call on the ended session says it has ended", v["message"].as_str().unwrap_or("").contains("ended"), v.clone());

    // The steps, without the pages' own hint texts (they name the fake password the pages accept).
    let mut text = serde_json::to_string_pretty(&std::mem::take(&mut k.steps))?;
    for h in PAGE_HINTS {
        text = text.replace(h, "");
    }
    std::fs::write(o.state.join("web-cases.json"), &text)?;
    let mut checks = std::mem::take(&mut k.checks);
    let hits: Vec<String> = files_containing(&o.state, SECRET_KEY);
    let pw_ok = !text.contains(PASSWORD);
    println!("{} no password in the recorded steps", if pw_ok { "ok  " } else { "FAIL" });
    checks.push(json!({"check": "no password in the recorded steps", "ok": pw_ok, "detail": null}));
    println!("{} the fake key is in no file of the state directory", if hits.is_empty() { "ok  " } else { "FAIL" });
    checks.push(json!({"check": "the fake key is in no file of the state directory", "ok": hits.is_empty(), "detail": hits}));
    let ok = checks.iter().all(|c| c["ok"] == true);
    let web_summary = web.finish().await;
    let decided = app.finish_approvals();
    write_summary(
        &o.state,
        &json!({
            "ok": ok, "checks": checks, "conversations": [c1.as_str(), c2.as_str()], "session": name,
            "web": web_summary, "approvals_decided": decided.as_array().map(Vec::len),
        }),
    )?;
    if !ok {
        return Err("some web cases failed (see summary.json)".into());
    }
    Ok(())
}
