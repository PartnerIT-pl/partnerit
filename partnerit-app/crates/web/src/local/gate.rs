//! The window's DevTools gate (spike 9.19a, checks 9 to 12): what the window forwards from the core to the browser on
//! the operator's computer, and how it rewrites it.
//!
//! An allow-list of method names alone would let the core read the workstation's files (`Page.navigate file://…`,
//! `DOM.setFileInputFiles` with a workstation path, `Target.createTarget file://…`), so seven methods also have
//! parameter rules:
//! - `Browser.setPermission`: only `clipboard-write`, and only `denied`: nothing is ever granted;
//! - `Page.navigate`: only `http` and `https` URLs with a host, and `about:blank`;
//! - `Target.createTarget`: only `about:blank`;
//! - `Fetch.continueRequest`: only `requestId` (a rewritten URL, method, body or headers would bypass the
//!   navigation hold's approval);
//! - `DOM.setFileInputFiles`: only paths relative to the session's staging directory, resolved there, canonicalised
//!   and compared by path components;
//! - `Browser.setDownloadBehavior`: forced to `allowAndName` into the session's download directory, events on;
//! - `Emulation.setUserAgentOverride`: only `userAgent` (a string) and `userAgentMetadata` (an object).
//!
//! `Fetch.enable` always keeps `handleAuthRequests` on: the window answers its own proxy's challenge, and without the
//! flag a page would stall on it (spike check 3). Every other method must be on [`ALLOW`], the commands the web layer
//! of the core sends (`crates/web`); a test below fails when that layer sends one that is missing. The few the web
//! layer sends only to a browser it started itself are on [`CORE_BROWSER_ONLY`] instead, and stay refused here.
//!
//! What the list still allows is stated in the plan: `Runtime.evaluate` and `Runtime.callFunctionOn` run scripts in the
//! page, and `Input.*` types into what has focus, as the core's own browser lets it. The gate protects against
//! mistakes; it is not a security boundary against a hostile core.

use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};

/// The commands the core's web layer sends (`crates/web/src`, the non-test code; spike 9.19a's list and
/// those added since).
pub const ALLOW: &[&str] = &[
    "Accessibility.getFullAXTree",
    "Accessibility.getPartialAXTree",
    "Browser.cancelDownload",
    "Browser.close",
    "Browser.getVersion",
    "Browser.resetPermissions",
    "Browser.setDownloadBehavior",
    "Browser.setPermission",
    "DOM.describeNode",
    "DOM.disable",
    "DOM.focus",
    "DOM.getBoxModel",
    "DOM.getContentQuads",
    "DOM.getDocument",
    "DOM.getFrameOwner",
    "DOM.getNodeForLocation",
    "DOM.resolveNode",
    "DOM.scrollIntoViewIfNeeded",
    "DOM.setFileInputFiles",
    "Emulation.setDeviceMetricsOverride",
    "Emulation.setFocusEmulationEnabled",
    "Emulation.setUserAgentOverride",
    "Fetch.continueRequest",
    "Fetch.continueWithAuth",
    "Fetch.enable",
    "Fetch.failRequest",
    "Input.dispatchKeyEvent",
    "Input.dispatchMouseEvent",
    "Input.insertText",
    "Page.captureScreenshot",
    "Page.createIsolatedWorld",
    "Page.enable",
    "Page.getFrameTree",
    "Page.getLayoutMetrics",
    "Page.getNavigationHistory",
    "Page.handleJavaScriptDialog",
    "Page.navigate",
    "Page.navigateToHistoryEntry",
    "Page.reload",
    "Page.screencastFrameAck",
    "Page.setInterceptFileChooserDialog",
    "Page.startScreencast",
    "Page.stopScreencast",
    "Runtime.callFunctionOn",
    "Runtime.evaluate",
    "Runtime.releaseObjectGroup",
    "Runtime.runIfWaitingForDebugger",
    "Security.enable",
    "Security.handleCertificateError",
    "Security.setOverrideCertificateErrors",
    "Target.closeTarget",
    "Target.createTarget",
    "Target.detachFromTarget",
    "Target.getTargetInfo",
    "Target.setAutoAttach",
    "Target.setDiscoverTargets",
];

/// Commands the web layer sends only to a browser the core started itself, never to one the window hosts: they stay
/// off [`ALLOW`] and are refused here (job-3cus). `session.rs` sends them in `client_hints`, which reads the client
/// hints in a short-lived `chrome://version/` tab and skips that for a window-hosted browser. That tab could not open
/// here anyway: `Target.createTarget` opens only `about:blank`, and `chrome://version/` shows the person's browser
/// executable, profile path and command line. Without that tab, `Target.attachToTarget` would only let the core attach
/// to targets that are not the session's auto-attached tabs (the browser target, workers, the window's own check tabs
/// of `egress.rs` while they live), and `Target.getTargets` would list them.
///
/// `Target.createBrowserContext` holds the tab that reads the browser's own clipboard (`clipboard.rs`). Here the clipboard
/// is the person's: the core must not read it.
pub const CORE_BROWSER_ONLY: &[&str] = &["Target.attachToTarget", "Target.createBrowserContext", "Target.getTargets"];

/// The events the core's web layer handles (informational: the window forwards every event but its own proxy's
/// authentication challenge).
pub const EVENTS: &[&str] = &[
    "Browser.downloadProgress",
    "Browser.downloadWillBegin",
    "Fetch.authRequired",
    "Fetch.requestPaused",
    "Inspector.targetCrashed",
    "Page.fileChooserOpened",
    "Page.frameNavigated",
    "Page.frameRequestedNavigation",
    "Page.frameStartedNavigating",
    "Page.frameStoppedLoading",
    "Page.javascriptDialogClosed",
    "Page.javascriptDialogOpening",
    "Page.loadEventFired",
    "Page.navigatedWithinDocument",
    "Page.screencastFrame",
    "Security.certificateError",
    "Security.visibleSecurityStateChanged",
    "Target.attachedToTarget",
    "Target.detachedFromTarget",
    "Target.targetCrashed",
    "Target.targetDestroyed",
    "Target.targetInfoChanged",
];

/// Ids at and above this are the window's own calls to the browser; the core's calls must stay below it, and the
/// answers to the window's calls are never forwarded. Chromium takes only ids that fit a 32-bit integer (it answers a
/// larger one "Message must have integer 'id' property"), so the window's range is [`WINDOW_IDS`, `i32::MAX`].
pub const WINDOW_IDS: u64 = 1 << 30;

/// Why a command was refused, for the error answer the core gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub String);

/// The gate of one session.
#[derive(Debug, Clone)]
pub struct Gate {
    download_dir: PathBuf,
    staging_dir: PathBuf,
}

/// Whether a URL may be shown in a tab: `http` or `https` with a host, or exactly `about:blank` when `blank` is true.
pub fn url_allowed(url: &str, blank: bool) -> bool {
    if blank && url == "about:blank" {
        return true;
    }
    let Some((scheme, rest)) = url.split_once("://") else { return false };
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) || scheme.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    !host.is_empty() && !host.starts_with(':') && !url.chars().any(|c| c.is_control())
}

impl Gate {
    /// `download_dir` and `staging_dir` must exist (they are canonicalised here).
    pub fn new(download_dir: &Path, staging_dir: &Path) -> Gate {
        let canon = |p: &Path| crate::canonical(p).unwrap_or_else(|_| p.to_path_buf());
        Gate { download_dir: canon(download_dir), staging_dir: canon(staging_dir) }
    }

    pub fn download_dir(&self) -> &Path {
        &self.download_dir
    }

    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    /// The message to forward (possibly rewritten), or why it is refused.
    pub fn check(&self, msg: &Value) -> Result<Value, Refusal> {
        let refuse = |why: &str| Err(Refusal(why.to_string()));
        let Some(id) = msg.get("id").and_then(Value::as_u64) else { return refuse("a command needs a numeric id") };
        if id >= WINDOW_IDS {
            return refuse("the id is in the window's own range");
        }
        let Some(method) = msg.get("method").and_then(Value::as_str) else { return refuse("a command needs a method") };
        if !ALLOW.contains(&method) {
            return Err(Refusal(format!("{method} is not on the window's allow-list")));
        }
        let mut params = match msg.get("params") {
            None | Some(Value::Null) => serde_json::Map::new(),
            Some(Value::Object(m)) => m.clone(),
            Some(_) => return refuse("params must be an object"),
        };
        let str_of = |p: &serde_json::Map<String, Value>, k: &str| p.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
        match method {
            "Page.navigate" => {
                // `about:blank` too: the session empties a tab whose page came with another certificate than the one
                // checked (job-ppmv).
                if !url_allowed(&str_of(&params, "url"), true) {
                    return refuse("only http and https addresses and about:blank are navigated to");
                }
            }
            "Page.createIsolatedWorld" => {
                // Not `grantUniveralAccess`: such a world would read every other site's frames.
                params.retain(|k, _| k == "frameId" || k == "worldName");
            }
            "Target.createTarget" => {
                if str_of(&params, "url") != "about:blank" {
                    return refuse("a new tab opens only about:blank");
                }
                // Only the URL: no new window outside the session's context, no background tricks.
                params.retain(|k, _| k == "url");
            }
            "Fetch.continueRequest" => {
                if params.keys().any(|k| k != "requestId") {
                    return refuse("Fetch.continueRequest carries only requestId");
                }
            }
            "Fetch.enable" => {
                params.insert("handleAuthRequests".into(), json!(true));
            }
            "Emulation.setUserAgentOverride" => {
                // Only the identity the session's pages see: the user agent of a headless local browser without its
                // headless token, with the browser's client hints when the core has them (`session.rs`,
                // `override_user_agent`). `acceptLanguage` and `platform` are not sent by the web layer and stay out.
                if !params.get("userAgent").is_some_and(|v| v.as_str().is_some_and(|u| !u.is_empty() && !u.chars().any(char::is_control))) {
                    return refuse("Emulation.setUserAgentOverride needs a userAgent string");
                }
                if params.get("userAgentMetadata").is_some_and(|m| !m.is_object()) {
                    return refuse("userAgentMetadata must be an object");
                }
                params.retain(|k, _| k == "userAgent" || k == "userAgentMetadata");
            }
            "Browser.setPermission" => {
                // The pages' writing to the clipboard is closed while an agent acts (`clipboard.rs`); after that
                // `Browser.resetPermissions` gives it back to the browser's own rules. Nothing is ever granted.
                if params.get("permission").is_none_or(|p| p["name"] != "clipboard-write") || str_of(&params, "setting") != "denied" {
                    return refuse("Browser.setPermission only denies the pages' clipboard-write");
                }
                params = serde_json::Map::from_iter([("permission".into(), json!({"name": "clipboard-write"})), ("setting".into(), json!("denied"))]);
            }
            "Browser.resetPermissions" => params = serde_json::Map::new(),
            "Browser.setDownloadBehavior" => {
                params = serde_json::Map::new();
                params.insert("behavior".into(), json!("allowAndName"));
                params.insert("downloadPath".into(), json!(self.download_dir.display().to_string()));
                params.insert("eventsEnabled".into(), json!(true));
            }
            "DOM.setFileInputFiles" => {
                let files = params.get("files").and_then(Value::as_array).cloned().unwrap_or_default();
                let mut resolved = Vec::new();
                for f in files {
                    let Some(rel) = f.as_str() else { return refuse("a file must be a string") };
                    match self.staged(rel) {
                        Some(p) => resolved.push(json!(p.display().to_string())),
                        None => return refuse("a file must be in the session's staging directory"),
                    }
                }
                params.insert("files".into(), json!(resolved));
            }
            _ => {}
        }
        let mut out = msg.clone();
        out["params"] = Value::Object(params);
        Ok(out)
    }

    /// A path relative to the staging directory, resolved there: `None` for an absolute path, a parent component, a
    /// file that does not exist, or one whose canonical path (links followed) leaves the directory.
    pub fn staged(&self, rel: &str) -> Option<PathBuf> {
        let p = Path::new(rel);
        if rel.is_empty() || p.components().any(|c| !matches!(c, Component::Normal(_))) {
            return None;
        }
        let full = crate::canonical(&self.staging_dir.join(p)).ok()?;
        (full.starts_with(&self.staging_dir) && full != self.staging_dir && full.is_file()).then_some(full)
    }
}

/// What the window does with an event of the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventAction {
    Forward,
    /// The window's own proxy asks for its credential: the window answers (`Fetch.continueWithAuth`, the request and
    /// the protocol session) and the event never reaches the core.
    AnswerProxy { request: String, session: Option<String> },
    /// A page target shows a URL that is not http, https or `about:blank`: the window closes it, and forwards the
    /// event.
    CloseTarget(String),
}

/// The window's decision on one event of the browser.
pub fn on_event(msg: &Value) -> EventAction {
    let method = msg.get("method").and_then(Value::as_str).unwrap_or_default();
    let p = msg.get("params").cloned().unwrap_or(Value::Null);
    match method {
        "Fetch.authRequired" if p["authChallenge"]["source"].as_str() == Some("Proxy") => EventAction::AnswerProxy {
            request: p["requestId"].as_str().unwrap_or_default().to_string(),
            session: msg.get("sessionId").and_then(Value::as_str).map(str::to_string),
        },
        "Target.targetCreated" | "Target.targetInfoChanged" | "Target.attachedToTarget" => {
            let info = &p["targetInfo"];
            let url = info["url"].as_str().unwrap_or_default();
            // An empty URL is a target that has not loaded anything yet.
            if info["type"].as_str() == Some("page") && !url.is_empty() && !url_allowed(url, true) {
                EventAction::CloseTarget(info["targetId"].as_str().unwrap_or_default().to_string())
            } else {
                EventAction::Forward
            }
        }
        _ => EventAction::Forward,
    }
}

/// The error answer to a refused command: the core's call fails at once with the reason.
pub fn refusal_answer(msg: &Value, why: &Refusal) -> Value {
    let mut a = json!({"id": msg.get("id").cloned().unwrap_or(Value::Null), "error": {"code": -32000, "message": format!("refused by the PartnerIT window: {}", why.0)}});
    if let Some(s) = msg.get("sessionId") {
        a["sessionId"] = s.clone();
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate() -> (tempfile::TempDir, Gate) {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("downloads")).unwrap();
        std::fs::create_dir_all(d.path().join("staging/1")).unwrap();
        std::fs::write(d.path().join("staging/1/report.txt"), b"x").unwrap();
        std::fs::write(d.path().join("secret.txt"), b"s").unwrap();
        let g = Gate::new(&d.path().join("downloads"), &d.path().join("staging"));
        (d, g)
    }

    fn cmd(method: &str, params: Value) -> Value {
        json!({"id": 7, "method": method, "params": params, "sessionId": "S1"})
    }

    #[test]
    fn a_method_outside_the_allow_list_is_refused() {
        let (_d, g) = gate();
        for m in ["Network.getCookies", "Storage.getCookies", "Page.printToPDF", "Page.addScriptToEvaluateOnNewDocument", "Fetch.fulfillRequest", "IO.read", "Target.attachToTarget", "Page.setDownloadBehavior", "Browser.grantPermissions"] {
            let e = g.check(&cmd(m, json!({}))).unwrap_err();
            assert!(e.0.contains("allow-list"), "{m}: {e:?}");
        }
        assert!(g.check(&cmd("Runtime.evaluate", json!({"expression": "1"}))).is_ok());
        assert!(g.check(&json!({"id": WINDOW_IDS, "method": "Runtime.evaluate"})).is_err(), "the window's id range");
        let a = refusal_answer(&cmd("IO.read", json!({})), &Refusal("x".into()));
        assert_eq!((a["id"].as_u64(), a["sessionId"].as_str(), a["error"]["code"].as_i64()), (Some(7), Some("S1"), Some(-32000)));
    }

    #[test]
    fn a_script_world_of_the_core_has_no_access_to_other_sites() {
        let (_d, g) = gate();
        let out = g.check(&cmd("Page.createIsolatedWorld", json!({"frameId": "F1", "worldName": "partnerit", "grantUniveralAccess": true}))).unwrap();
        assert_eq!(out["params"], json!({"frameId": "F1", "worldName": "partnerit"}));
    }

    #[test]
    fn navigations_take_only_http_https_and_about_blank() {
        let (_d, g) = gate();
        for url in ["file:///etc/passwd", "chrome://settings", "chrome-untrusted://x", "devtools://devtools", "view-source:http://a.test/", "javascript:alert(1)", "data:text/html,x", "blob:http://a.test/1", "ftp://a.test/", "", " http://a.test/", "http://", "about:blank#x", "about:srcdoc", "http:///x"] {
            assert!(g.check(&cmd("Page.navigate", json!({"url": url}))).is_err(), "{url:?}");
        }
        for url in ["http://a.test/", "https://a.test:8443/x?y#z", "HTTPS://A.TEST/", "about:blank"] {
            assert!(g.check(&cmd("Page.navigate", json!({"url": url}))).is_ok(), "{url:?}");
        }
        assert!(g.check(&cmd("Target.createTarget", json!({"url": "file:///etc/passwd"}))).is_err());
        assert!(g.check(&cmd("Target.createTarget", json!({"url": "http://a.test/"}))).is_err());
        let ok = g.check(&cmd("Target.createTarget", json!({"url": "about:blank", "newWindow": true}))).unwrap();
        assert_eq!(ok["params"], json!({"url": "about:blank"}));
    }

    #[test]
    fn parameter_rules() {
        let (d, g) = gate();
        assert!(g.check(&cmd("Fetch.continueRequest", json!({"requestId": "r1"}))).is_ok());
        assert!(g.check(&cmd("Fetch.continueRequest", json!({"requestId": "r1", "url": "http://b.test/"}))).is_err());
        assert!(g.check(&cmd("Fetch.continueRequest", json!({"requestId": "r1", "headers": []}))).is_err());
        let e = g.check(&cmd("Fetch.enable", json!({"patterns": [], "handleAuthRequests": false}))).unwrap();
        assert_eq!(e["params"]["handleAuthRequests"], json!(true));
        let dl = g.check(&cmd("Browser.setDownloadBehavior", json!({"behavior": "allow", "downloadPath": "/tmp/elsewhere", "browserContextId": "c"}))).unwrap();
        assert_eq!(dl["params"], json!({"behavior": "allowAndName", "downloadPath": g.download_dir().display().to_string(), "eventsEnabled": true}));
        let up = g.check(&cmd("DOM.setFileInputFiles", json!({"files": ["1/report.txt"], "backendNodeId": 3}))).unwrap();
        assert_eq!(up["params"]["files"][0].as_str().map(Path::new), Some(g.staging_dir().join("1/report.txt").as_path()));
        assert_eq!(up["params"]["backendNodeId"], json!(3));
        let outside = d.path().join("secret.txt").display().to_string();
        for f in [outside.as_str(), "../secret.txt", "1/../../secret.txt", "1/missing.txt", "1", ""] {
            assert!(g.check(&cmd("DOM.setFileInputFiles", json!({"files": [f]}))).is_err(), "{f:?}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(d.path().join("secret.txt"), d.path().join("staging/1/link.txt")).unwrap();
            assert!(g.check(&cmd("DOM.setFileInputFiles", json!({"files": ["1/link.txt"]}))).is_err(), "a link out of the directory");
        }
    }

    #[test]
    fn proxy_challenges_and_foreign_targets() {
        let proxy = json!({"method": "Fetch.authRequired", "sessionId": "S1", "params": {"requestId": "i1", "authChallenge": {"source": "Proxy", "scheme": "basic"}}});
        assert_eq!(on_event(&proxy), EventAction::AnswerProxy { request: "i1".into(), session: Some("S1".into()) });
        let server = json!({"method": "Fetch.authRequired", "params": {"requestId": "i2", "authChallenge": {"source": "Server"}}});
        assert_eq!(on_event(&server), EventAction::Forward);
        let t = |url: &str, ty: &str| json!({"method": "Target.targetInfoChanged", "params": {"targetInfo": {"targetId": "T1", "type": ty, "url": url}}});
        assert_eq!(on_event(&t("chrome://newtab/", "page")), EventAction::CloseTarget("T1".into()));
        assert_eq!(on_event(&t("file:///etc/passwd", "page")), EventAction::CloseTarget("T1".into()));
        for ok in ["about:blank", "https://a.test/", ""] {
            assert_eq!(on_event(&t(ok, "page")), EventAction::Forward, "{ok}");
        }
        assert_eq!(on_event(&t("chrome://gpu", "service_worker")), EventAction::Forward, "only page targets");
    }

    #[test]
    fn the_user_agent_override_carries_only_the_user_agent_and_its_client_hints() {
        let (_d, g) = gate();
        let meta = json!({"brands": [{"brand": "Chromium", "version": "159"}], "platform": "Linux", "mobile": false});
        let ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
        let ok = g.check(&cmd("Emulation.setUserAgentOverride", json!({"userAgent": ua, "userAgentMetadata": meta, "acceptLanguage": "xx", "platform": "Win32"}))).unwrap();
        assert_eq!(ok["params"], json!({"userAgent": ua, "userAgentMetadata": meta}));
        assert_eq!(ok["sessionId"], json!("S1"));
        assert!(g.check(&cmd("Emulation.setUserAgentOverride", json!({"userAgent": ua}))).is_ok(), "without client hints");
        for bad in [json!({}), json!({"userAgent": ""}), json!({"userAgent": 3}), json!({"userAgent": "a\nb"}), json!({"userAgent": ua, "userAgentMetadata": "x"})] {
            assert!(g.check(&cmd("Emulation.setUserAgentOverride", bad.clone())).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_permission_is_never_granted() {
        let (_d, g) = gate();
        let p = |name: &str, setting: &str| cmd("Browser.setPermission", json!({"permission": {"name": name, "allowWithoutSanitization": true}, "setting": setting, "origin": "http://a.test"}));
        for (name, setting) in [("clipboard-write", "granted"), ("clipboard-read", "denied"), ("clipboard-read", "granted"), ("clipboard-write", "prompt"), ("geolocation", "denied"), ("", "")] {
            assert!(g.check(&p(name, setting)).is_err(), "{name} {setting}");
        }
        assert_eq!(g.check(&p("clipboard-write", "denied")).unwrap()["params"], json!({"permission": {"name": "clipboard-write"}, "setting": "denied"}));
    }

    #[test]
    fn commands_for_the_cores_own_browser_are_refused() {
        let (_d, g) = gate();
        for m in CORE_BROWSER_ONLY {
            assert!(!ALLOW.contains(m), "{m} is on both lists");
            let e = g.check(&cmd(m, json!({"targetId": "T1", "flatten": true}))).unwrap_err();
            assert!(e.0.contains("allow-list"), "{m}: {e:?}");
        }
        // `client_hints`'s tab: never opened in the person's browser, also not in the background.
        assert!(g.check(&cmd("Target.createTarget", json!({"url": "chrome://version/", "background": true}))).is_err());
    }

    /// Every protocol method named in the non-test code of `crates/web/src` (outside this module) is either a command
    /// on the allow-list or a known event: a new command of the web layer fails here until the list says it is safe.
    #[test]
    fn the_allow_list_covers_what_the_web_layer_sends() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut unknown = Vec::new();
        for entry in std::fs::read_dir(&src).unwrap().flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let code = text.split("#[cfg(test)]").next().unwrap().split("#[cfg(all(test").next().unwrap();
            let mut i = 0;
            while let Some(off) = code[i..].find('"') {
                let start = i + off + 1;
                let Some(len) = code[start..].find('"') else { break };
                let lit = &code[start..start + len];
                i = start + len + 1;
                let mut parts = lit.splitn(2, '.');
                let (Some(domain), Some(name)) = (parts.next(), parts.next()) else { continue };
                let is_method = domain.len() > 1
                    && domain.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                    && domain.chars().all(|c| c.is_ascii_alphabetic())
                    && name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                    && name.chars().all(|c| c.is_ascii_alphanumeric());
                if is_method && !ALLOW.contains(&lit) && !EVENTS.contains(&lit) && !CORE_BROWSER_ONLY.contains(&lit) {
                    unknown.push(format!("{}: {lit}", path.file_name().unwrap().to_string_lossy()));
                }
            }
        }
        assert!(unknown.is_empty(), "methods of crates/web missing from the window's lists: {unknown:?}");
    }
}
