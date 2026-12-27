//! What a browser gets whose only way out is a session's proxy, so that nothing goes past it: the operator's own browser of a
//! local session (`local/mod.rs`), and the core's browser of a session that reaches its panel through a tunnel (job-vygv).
//! Whether the browser obeys is checked at every start (`egress.rs`).

use crate::browser::{BrowserKind, PREFERENCES};
use serde_json::{json, Value};

/// The switches of a browser whose only way out is the session's proxy on `port`, after those of every start (`browser.rs`): of the local
/// mode, and of a tunnelled session whose browser the core runs.
pub fn local_switches(port: u16) -> Vec<String> {
    vec![
        format!("--proxy-server=http://127.0.0.1:{port}"),
        "--proxy-bypass-list=<-loopback>".into(),
        "--disable-quic".into(),
        "--webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        // Chromium hides the computer's addresses from a page behind mDNS names, and for that it joins the mDNS group of the operator's
        // network as soon as a page makes an `RTCPeerConnection`. Under the policy above no address is gathered, so there is nothing to hide;
        // the exception is a managed policy that allows some sites more (`WebRtcIPHandlingUrl`, see the limits in `egress.rs`).
        "--disable-features=WebRtcHideLocalIpsWithMdns".into(),
    ]
}

/// The profile's preferences: those of every start, and the WebRTC policy as a second line behind the switch.
pub fn local_preferences() -> String {
    let mut v: Value = serde_json::from_str(PREFERENCES).expect("the preferences are JSON");
    v["webrtc"] = json!({"ip_handling_policy": "disable_non_proxied_udp"});
    v.to_string()
}

/// Whether the window takes WebRTC out of every page of this browser instead of relying on the policy above (job-a9rl;
/// how: `take_webrtc_out` in `browser.rs`).
///
/// Measured with version 159, on Linux and on Windows: Edge applies the policy of the switch and of the preference to a tab
/// only after the tab's first page has loaded. When a tab opens with an address (a middle, Ctrl or Shift click on a link,
/// `Target.createTarget`), the scripts of that page and of its empty frames gather UDP candidates with the computer's
/// address. No switch or feature was found that brings the policy forward. A page that another page opens, a frame, and
/// every later page of the tab obey. Chromium and Chrome obeyed in every case; a configured browser of another name was
/// not measured and is treated like Edge.
///
/// The cost: a page in Edge has no `RTCPeerConnection`, also not for the calls the policy would let through the proxy.
pub(crate) fn takes_webrtc_out(kind: BrowserKind) -> bool {
    !matches!(kind, BrowserKind::Chromium | BrowserKind::Chrome)
}
