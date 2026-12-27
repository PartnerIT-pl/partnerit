//! The launch check of a browser whose only way out is a session's proxy (job-as27, audit finding F-836534da7c): before the
//! session gets the browser, whoever started it checks that it really sends its connections through that proxy and keeps
//! WebRTC off its computer's own network, and refuses the session when it does not. The window checks the operator's own
//! browser of a local session (`crate::local`); the core checks its browser of a session that reaches its panel through a
//! tunnel ([`crate::Browser::launch`]). "The window" below is the one that checks. Nothing of the check leaves the
//! computer: the proxy answers its pages itself, and the panel gets no request.
//!
//! The switches of `proxied.rs` (`--proxy-server`, `--proxy-bypass-list=<-loopback>`,
//! `--webrtc-ip-handling-policy`) are only one source of the browser's settings: a managed browser policy (`ProxyMode`,
//! `ProxySettings`, `WebRtcIPHandlingPolicy`, set by an administrator for the workstation's Chrome, Chromium or Edge)
//! takes priority over them, and the browser then connects from the workstation itself, past the core's relay rule.
//! Reading the policies would mean one place per browser and system (files, the registry, the cloud); the check
//! instead watches what the browser does:
//!
//! 1. a background tab opens `http://partnerit-proxy-check.invalid/<token>/name` (a reserved name that never
//!    resolves): only the proxy can answer it, and it does so itself, without relaying;
//! 2. the page served there gathers WebRTC candidates without any server and reports how many are UDP ones (the
//!    switch's policy gathers none; a browser that may use UDP directly gathers the workstation's host candidate), for
//!    itself and for an empty frame it makes. The check's tab opens with its address, as a link opened in a new tab
//!    does: the case in which Edge does not apply the policy in time, where the window takes WebRTC out of the pages
//!    (`takes_webrtc_out` in `proxied.rs`, job-a9rl) and the check shows whether that worked;
//! 3. a second tab opens `http://127.0.0.1:<port>/<token>/loopback`, where `<port>` is a listener of the window: the
//!    proxy answers it when the browser sends loopback through the proxy, the listener sees it when the browser
//!    connects directly.
//!
//! The browser passes when the proxy saw both pages, the report says no UDP candidate, and the listener saw nothing.
//! Then it reads the browser's own list of the policies in effect (`chrome://policy`), whatever their source, for one
//! thing the pages cannot show: a managed policy that sets WebRTC for single sites (`WebRtcIPHandlingUrl`, Chromium 133
//! and later) applies to those sites only, not to the check's page (job-5hx2). A site it allows UDP is refused like a
//! general policy: its pages could go past the proxy and learn the workstation's address.
//!
//! Anything else (a direct connection, a UDP candidate, or no answer within [`CHECK_TIMEOUT`]) ends the launch with
//! `proxy_bypassed`. The token is random per launch; requests without it are answered `404` and recorded nowhere.
//!
//! Limits: the check covers a policy that sends everything, or loopback, directly; a PAC script that sends only some
//! other names or networks directly (for example the company's own) is not seen. The policies are read once, at the
//! start: one that comes to the running browser later is not seen, and neither is any when the browser does not show the
//! list (a policy can block `chrome://policy` too), which the log says; the session starts then. The check guards against a
//! mistake in the workstation's setup, not against a hostile program; it is no security boundary.

use crate::cdp::Connection;
use crate::error::WebError;
use crate::proxy::{absolute_http, OwnPages};
use serde_json::{json, Value};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// The reserved name of the check's first page (RFC 6761: `.invalid` never resolves).
pub const CHECK_HOST: &str = "partnerit-proxy-check.invalid";

/// How long the browser has to load the check's pages.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(20);

/// What the check has seen so far.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Seen {
    /// The first page came through the proxy.
    pub name: bool,
    /// The loopback page came through the proxy.
    pub loopback: bool,
    /// The WebRTC report: the number of UDP candidates.
    pub udp: Option<u32>,
    /// The browser connected to the window's listener directly.
    pub direct: bool,
}

impl Seen {
    /// `Some(Ok)` when the browser passed, `Some(Err(why))` when it failed, `None` while undecided.
    pub fn verdict(&self) -> Option<Result<(), String>> {
        if self.direct {
            return Some(Err("the browser connected to 127.0.0.1 directly, not through PartnerIT's proxy".into()));
        }
        if let Some(n) = self.udp.filter(|n| *n > 0) {
            return Some(Err(format!("the browser may use WebRTC over UDP directly ({n} UDP candidate(s))")));
        }
        (self.name && self.loopback && self.udp == Some(0)).then_some(Ok(()))
    }
}

/// The check of one launch: the proxy answers its pages, the window's listener catches direct connections.
pub struct ProxyCheck {
    token: String,
    port: u16,
    active: AtomicBool,
    seen: watch::Sender<Seen>,
    listener: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for ProxyCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyCheck").field("port", &self.port).finish()
    }
}

/// The check page: gathers WebRTC candidates without a server (at most 3 s) and reports the UDP ones.
fn page(token: &str) -> String {
    format!(
        "<!doctype html><title>PartnerIT</title><body><script>(async()=>{{let udp=0;const f=document.createElement('iframe');document.body.append(f);\
         await Promise.all([window,f.contentWindow].map(async w=>{{try{{const pc=new w.RTCPeerConnection({{iceServers:[]}});\
         pc.createDataChannel('c');pc.onicecandidate=e=>{{if(e.candidate&&/ udp /i.test(e.candidate.candidate||''))udp++}};\
         await pc.setLocalDescription(await pc.createOffer());await new Promise(r=>{{const t=setTimeout(r,3000);\
         pc.onicegatheringstatechange=()=>{{if(pc.iceGatheringState==='complete'){{clearTimeout(t);r()}}}}}});pc.close()}}catch(e){{}}}}));\
         fetch('/{token}/webrtc?udp='+udp,{{cache:'no-store'}})}})()</script>"
    )
}

fn reply(status: &str, content_type: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

impl OwnPages for ProxyCheck {
    fn answer(&self, method: &str, target: &str) -> Option<Vec<u8>> {
        ProxyCheck::answer(self, method, target)
    }
}

impl ProxyCheck {
    /// A new check with a random token and the window's listener on `127.0.0.1`.
    pub async fn start() -> std::io::Result<Arc<ProxyCheck>> {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).map_err(|e| std::io::Error::other(e.to_string()))?;
        let token: String = b.iter().map(|x| format!("{x:02x}")).collect();
        let l = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = l.local_addr()?.port();
        let check = Arc::new(ProxyCheck { token, port, active: AtomicBool::new(true), seen: watch::channel(Seen::default()).0, listener: Mutex::new(None) });
        let weak = Arc::downgrade(&check);
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let weak = weak.clone();
                tokio::spawn(async move {
                    let mut got = Vec::new();
                    let mut buf = [0u8; 4096];
                    let read = tokio::time::timeout(Duration::from_secs(5), async {
                        while !got.windows(4).any(|w| w == b"\r\n\r\n") && got.len() < 16 * 1024 {
                            match s.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => got.extend_from_slice(&buf[..n]),
                            }
                        }
                    });
                    let _ = read.await;
                    let Some(c) = weak.upgrade() else { return };
                    // Only the browser knows the token: another program that happens to connect proves nothing.
                    if c.active.load(Ordering::SeqCst) && String::from_utf8_lossy(&got).contains(&c.token) {
                        c.seen.send_modify(|s| s.direct = true);
                    }
                    let _ = s.write_all(&reply("404 Not Found", "text/plain", "")).await;
                });
            }
        });
        *check.listener.lock().unwrap_or_else(|p| p.into_inner()) = Some(task);
        Ok(check)
    }

    /// The URLs the browser opens: the first page and the loopback page.
    pub fn urls(&self) -> [String; 2] {
        [format!("http://{CHECK_HOST}/{}/name", self.token), format!("http://127.0.0.1:{}/{}/loopback", self.port, self.token)]
    }

    /// The proxy's answer to a request for one of the check's pages, before its credential is asked for (the browser
    /// has no answer to the proxy's challenge yet: the core enables that later). `None`: not the check's.
    pub fn answer(&self, method: &str, target: &str) -> Option<Vec<u8>> {
        if !self.active.load(Ordering::SeqCst) || method.eq_ignore_ascii_case("CONNECT") {
            return None;
        }
        let ((host, port), path) = absolute_http(target)?;
        let mine = format!("/{}/", self.token);
        if host == CHECK_HOST && port == 80 {
            let Some(rest) = path.strip_prefix(&mine) else { return Some(reply("404 Not Found", "text/plain", "")) };
            if rest == "name" {
                self.seen.send_modify(|s| s.name = true);
                return Some(reply("200 OK", "text/html; charset=utf-8", &page(&self.token)));
            }
            if let Some(n) = rest.strip_prefix("webrtc?udp=").and_then(|n| n.parse::<u32>().ok()) {
                self.seen.send_modify(|s| s.udp = Some(n));
                return Some(reply("204 No Content", "text/plain", ""));
            }
            return Some(reply("404 Not Found", "text/plain", ""));
        }
        if host == "127.0.0.1" && port == self.port {
            if path.strip_prefix(&mine) == Some("loopback") {
                self.seen.send_modify(|s| s.loopback = true);
                return Some(reply("200 OK", "text/html; charset=utf-8", "<!doctype html><title>PartnerIT</title>"));
            }
            return Some(reply("404 Not Found", "text/plain", ""));
        }
        None
    }

    /// Waits for the verdict, at most `within`.
    pub async fn verdict(&self, within: Duration) -> Result<(), String> {
        let mut rx = self.seen.subscribe();
        let decided = tokio::time::timeout(within, async { rx.wait_for(|s| s.verdict().is_some()).await.map(|s| s.clone()) }).await;
        match decided {
            Ok(Ok(s)) => s.verdict().expect("decided"),
            Ok(Err(_)) => Err("the check ended".into()),
            Err(_) => {
                let s = self.seen.borrow().clone();
                Err(format!(
                    "the browser did not load the check pages through PartnerIT's proxy within {} s (first page {}, loopback page {}, WebRTC report {})",
                    within.as_secs(),
                    if s.name { "seen" } else { "not seen" },
                    if s.loopback { "seen" } else { "not seen" },
                    if s.udp.is_some() { "seen" } else { "not seen" }
                ))
            }
        }
    }

    /// Ends the check: the proxy forgets its pages and the listener closes.
    pub fn finish(&self) {
        self.active.store(false, Ordering::SeqCst);
        if let Some(t) = self.listener.lock().unwrap_or_else(|p| p.into_inner()).take() {
            t.abort();
        }
    }
}

impl Drop for ProxyCheck {
    fn drop(&mut self) {
        self.finish();
    }
}

/// The started browser, as the check talks to it.
pub(crate) trait Pipe {
    /// A call and the browser's whole answer (`result` or `error`); `None` without one.
    fn call(&self, method: &str, params: Value, session: Option<&str>) -> impl Future<Output = Option<Value>> + Send;
    /// The page of the browser's own that the check reads now: it must not be closed like others that are no web page.
    fn own_page(&self, _target: Option<&str>) {}
}

/// The core's own connection, before a session uses it.
impl Pipe for Connection {
    async fn call(&self, method: &str, params: Value, session: Option<&str>) -> Option<Value> {
        match Connection::call(self, method, params, session).await {
            Ok(v) => Some(json!({"result": v})),
            Err(e @ (WebError::Protocol(..) | WebError::TargetGone(_))) => Some(json!({"error": e.to_string()})),
            Err(_) => None,
        }
    }
}

/// Runs the check on a started browser through calls on its pipe; the tabs it opened are closed and gone before it returns.
pub(crate) async fn run(bridge: &impl Pipe, check: &ProxyCheck) -> Result<(), String> {
    let mut targets = Vec::new();
    for url in check.urls() {
        // An ordinary background tab, which the person's browser window shows for a moment. Not a hidden one
        // (`hidden: true`): measured with Chromium 159, a hidden tab does not get the browser's WebRTC setting and
        // reports a UDP candidate with the switch in place, so it would check something other than the session's tabs.
        match bridge.call("Target.createTarget", json!({"url": url, "background": true}), None).await {
            Some(r) if r["result"]["targetId"].is_string() => targets.push(r["result"]["targetId"].clone()),
            Some(r) => return Err(format!("the browser did not open the check's tab: {}", r["error"])),
            None => return Err("the browser did not answer".into()),
        }
    }
    let mut verdict = check.verdict(CHECK_TIMEOUT).await;
    check.finish();
    if verdict.is_ok() {
        let (policies, target) = policies(bridge).await;
        targets.extend(target);
        match policies {
            Some(p) => {
                if let Some(site) = udp_site(&p) {
                    let site: String = site.chars().filter(|c| !c.is_control()).take(200).collect();
                    verdict = Err(format!("a policy of this browser (WebRtcIPHandlingUrl) lets pages of {site} use WebRTC over UDP directly"));
                }
            }
            None => tracing::warn!("the browser does not show its policies: whether one sets WebRTC for single sites is not known"),
        }
    }
    for t in &targets {
        let _ = bridge.call("Target.closeTarget", json!({"targetId": t}), None).await;
    }
    // A tab still listed when the core turns auto-attach on would be taken for the session's first tab (as in
    // `session.rs`, `client_hints`): wait, briefly, until the check's tabs are gone.
    let until = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < until {
        let Some(r) = bridge.call("Target.getTargets", json!({}), None).await else { break };
        let listed = r["result"]["targetInfos"].as_array().is_some_and(|l| l.iter().any(|i| targets.contains(&i["targetId"])));
        if !listed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    verdict
}

/// Run in `chrome://policy`: asks for the policies in effect as the page itself does, and gives the values of
/// `WebRtcIPHandlingUrl` (one for each group that has it) as JSON; an empty text when this is not that page or it says nothing.
const POLICIES_JS: &str = "new Promise(done=>{setTimeout(()=>done(''),4000);if(typeof chrome!=='object'||!chrome.send)return done('');\
    import('chrome://resources/js/cr.js').then(m=>{m.addWebUiListener('policies-updated',(...said)=>{const g=said.map(v=>v&&v.policyGroups).find(g=>g&&typeof g==='object');if(!g)return done('');\
    done(JSON.stringify(Object.values(g).map(x=>x&&x.policies&&x.policies.WebRtcIPHandlingUrl).filter(Boolean).map(p=>p.value)))});\
    chrome.send('listenPoliciesUpdates')}).catch(()=>done(''))})";

/// The values of the browser's `WebRtcIPHandlingUrl` policy; `None` when the browser does not say. With the tab opened for it.
async fn policies(bridge: &impl Pipe) -> (Option<Vec<Value>>, Option<Value>) {
    let opened = bridge.call("Target.createTarget", json!({"url": "chrome://policy/", "background": true}), None).await;
    let Some(target) = opened.map(|r| r["result"]["targetId"].clone()).filter(|t| t.is_string()) else { return (None, None) };
    bridge.own_page(target.as_str());
    let read = async {
        let attached = bridge.call("Target.attachToTarget", json!({"targetId": target, "flatten": true}), None).await?;
        let session = attached["result"]["sessionId"].as_str()?.to_owned();
        let until = std::time::Instant::now() + Duration::from_secs(8);
        // The tab is empty until its page is there.
        while std::time::Instant::now() < until {
            let r = bridge.call("Runtime.evaluate", json!({"expression": POLICIES_JS, "awaitPromise": true, "returnByValue": true}), Some(&session)).await?;
            if let Some(v) = r["result"]["result"]["value"].as_str().and_then(|v| serde_json::from_str(v).ok()) {
                return Some(v);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        None
    };
    let found = read.await;
    bridge.own_page(None);
    (found, Some(target))
}

/// The first site that the policy lets use UDP directly. The entries are read in order and the first that matches counts.
fn udp_site(values: &[serde_json::Value]) -> Option<String> {
    values.iter().find_map(|v| {
        // The page of an older browser may give the list as text.
        let v = v.as_str().and_then(|t| serde_json::from_str(t).ok()).unwrap_or_else(|| v.clone());
        let entries = v.as_array()?.iter().map(|e| (e["url"].as_str().unwrap_or_default(), e["handling"].as_str().unwrap_or_default()));
        let mut read = entries.map_while({
            let mut all = false;
            move |(url, handling)| {
                let (proxied, over) = (handling == "disable_non_proxied_udp", all);
                all = url == "*";
                (!over).then_some((url, proxied))
            }
        });
        read.find(|(_, proxied)| !proxied).map(|(url, _)| url.to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_proxy_answers_only_the_check_pages_with_the_token() {
        let c = ProxyCheck::start().await.unwrap();
        let [name, loopback] = c.urls();
        assert!(c.answer("CONNECT", &format!("{CHECK_HOST}:443")).is_none());
        assert!(c.answer("GET", "http://example.test/").is_none(), "other targets go the usual way");
        let other = String::from_utf8(c.answer("GET", &format!("http://{CHECK_HOST}/wrong/name")).unwrap()).unwrap();
        assert!(other.starts_with("HTTP/1.1 404"), "{other}");
        assert!(String::from_utf8(c.answer("GET", &format!("http://{CHECK_HOST}/favicon.ico")).unwrap()).unwrap().starts_with("HTTP/1.1 404"), "the reserved name is never relayed");
        assert_eq!(c.seen.borrow().clone(), Seen::default());
        let p = String::from_utf8(c.answer("GET", &name).unwrap()).unwrap();
        assert!(p.starts_with("HTTP/1.1 200") && p.contains("RTCPeerConnection"), "{p}");
        assert!(c.answer("GET", &loopback).is_some());
        assert_eq!(c.seen.borrow().verdict(), None, "no WebRTC report yet");
        let token = name.split('/').nth(3).unwrap().to_string();
        c.answer("GET", &format!("http://{CHECK_HOST}/{token}/webrtc?udp=0"));
        assert_eq!(c.verdict(Duration::from_secs(1)).await, Ok(()));
        c.finish();
        assert!(c.answer("GET", &name).is_none(), "after the check the proxy treats the name as any other");
    }

    #[tokio::test]
    async fn a_direct_connection_or_a_udp_candidate_fails() {
        let c = ProxyCheck::start().await.unwrap();
        let [_, loopback] = c.urls();
        // A program without the token proves nothing.
        let port = c.port;
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
        let mut sink = Vec::new();
        let _ = s.read_to_end(&mut sink).await;
        assert!(!c.seen.borrow().direct);
        // The browser connecting directly does.
        let path = loopback.split_once(&format!(":{port}")).unwrap().1.to_string();
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes()).await.unwrap();
        let _ = s.read_to_end(&mut sink).await;
        let v = c.verdict(Duration::from_secs(2)).await;
        assert!(v.as_ref().is_err_and(|e| e.contains("directly")), "{v:?}");

        let c = ProxyCheck::start().await.unwrap();
        let [name, _] = c.urls();
        let token = name.split('/').nth(3).unwrap().to_string();
        c.answer("GET", &format!("http://{CHECK_HOST}/{token}/webrtc?udp=2"));
        let v = c.verdict(Duration::from_secs(1)).await;
        assert!(v.as_ref().is_err_and(|e| e.contains("UDP")), "{v:?}");
    }

    #[test]
    fn the_sites_a_policy_lets_use_udp() {
        let site = |v: serde_json::Value| udp_site(&[v]);
        let proxied = "disable_non_proxied_udp";
        assert_eq!(udp_site(&[]), None);
        assert_eq!(site(serde_json::json!([{"url": "https://a.test", "handling": proxied}, {"url": "https://b.test", "handling": "default"}])).as_deref(), Some("https://b.test"));
        assert_eq!(site(serde_json::json!([{"url": "https://a.test", "handling": proxied}])), None);
        // The entry for every site comes first: the second is never used.
        assert_eq!(site(serde_json::json!([{"url": "*", "handling": proxied}, {"url": "https://b.test", "handling": "default"}])), None);
        assert_eq!(site(serde_json::json!("[{\"url\": \"*\", \"handling\": \"default_public_interface_only\"}]")).as_deref(), Some("*"));
    }

    #[tokio::test]
    async fn no_answer_is_a_failure() {
        let c = ProxyCheck::start().await.unwrap();
        let v = c.verdict(Duration::from_millis(200)).await;
        assert!(v.as_ref().is_err_and(|e| e.contains("not seen")), "{v:?}");
    }
}
