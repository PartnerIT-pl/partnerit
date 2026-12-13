//! Window keys and pairing in the whole core: an unpaired key is refused on the local socket, also from a second
//! client while a window is attached, and such a client cannot answer that window's questions or take its link; a
//! wrong code five times spends the code; a pairing while a window is attached needs that window's confirmation; a
//! revoked key is refused and its link closed; every pairing and revocation is an audit record and is listed for the
//! next window; the code file is private; a window on this computer pairs by itself.

mod program;

use partnerit_link::pairing::{CODE_ATTEMPTS, PAIRING_TIME_LIMIT};
use partnerit_link::*;
use partnerit_services::rt;
use program::*;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::timeout;

fn state_dir(core: &Core) -> PathBuf {
    core.dir.path().join("s")
}

fn hello(key: &WindowKeyPair) -> WindowHello<'_> {
    WindowHello { id: "window-test", key, resume: None, desktop: None, x11: None }
}

/// A pairing attempt on the local socket with `code`.
async fn pair_with(socket: &Path, key: &WindowKeyPair, code: &PairingCode) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
    let (r, mut w) = open_raw(socket).await;
    state_transport(&mut w, Transport::Local).await.unwrap();
    pair(r, w, &hello(key), code, &[], PAIRING_TIME_LIMIT, Options::default()).await
}

/// The audit records of `kind` in the core's log.
fn records(data: &Path, kind: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(data.join("standalone/audit")).unwrap().flatten() {
        if e.path().extension().is_some_and(|x| x == "jsonl") {
            for l in std::fs::read_to_string(e.path()).unwrap().lines() {
                let v: Value = serde_json::from_str(l).unwrap();
                if v["kind"] == kind {
                    out.push(v);
                }
            }
        }
    }
    out
}

/// A client that skips the handshake: after the transport it sends a call, an answer and a decision straight away.
async fn without_handshake(socket: &Path, question: &str) -> Value {
    use tokio::io::AsyncWriteExt;
    let (mut r, mut w) = open_raw(socket).await;
    state_transport(&mut w, Transport::Local).await.unwrap();
    let frames = [
        json!({"jsonrpc": "2.0", "method": "answer", "params": {"id": question, "choice": "confirm"}}),
        json!({"jsonrpc": "2.0", "id": 1, "method": "ui.call", "params": {"command": "approval_decide", "args": {"id": "a1", "decision": "approve"}}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "ui.call", "params": {"command": "prompt_answer", "args": {"id": 1, "choice": "text", "value": "visibly-fake"}}}),
    ];
    for f in frames {
        let _ = w.write_all(&frame::encode(0, frame::DATA, f.to_string().as_bytes())).await;
    }
    let f = timeout(Duration::from_secs(5), frame::read_frame(&mut r)).await.unwrap().unwrap().unwrap();
    serde_json::from_slice(&f.payload).unwrap()
}

#[test]
fn an_unpaired_key_is_refused_also_from_a_second_client_and_cannot_act_for_the_attached_window() {
    let core = Core::start(Default::default());
    let attached = WindowKeyPair::generate().unwrap();
    core.list(&attached.public());
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, _questions) = link(&socket, &attached).await.expect("the paired window links");

        // A second local client, as an agent's shell would connect: refused, and the attached link stays.
        let stranger = WindowKeyPair::generate().unwrap();
        let Err(e) = link(&socket, &stranger).await else { panic!("an unpaired key is refused") };
        assert_eq!(e.code(), "window_key_not_accepted", "{e}");
        let refusal = without_handshake(&socket, "q1").await;
        assert_eq!((refusal["type"].as_str(), refusal["code"].as_str()), (Some("refused"), Some("malformed_handshake")), "{refusal}");
        assert!(!window.is_closed(), "no takeover by a client that did not authenticate");
        assert!(core.program().window_attached());
        let status = call(&window, "tools_status", json!(null)).await;
        assert_eq!(status["state"], "ready");
    });
    core.stop();
}

#[test]
fn five_wrong_codes_spend_the_code_and_the_code_file_is_private() {
    let core = Core::start(Default::default());
    let socket = core.socket();
    let right = partnerit_core::admin::pair(&state_dir(&core)).unwrap();
    // Windows: both keep the access list of the account's directory.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = state_dir(&core).join(pairing::CODE_FILE);
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600, "the code file is the account's only");
        assert_eq!(std::fs::metadata(state_dir(&core)).unwrap().permissions().mode() & 0o777, 0o700, "in a private directory");
    }
    let key = WindowKeyPair::generate().unwrap();
    rt::block_on(async {
        for i in 0..CODE_ATTEMPTS {
            let e = pair_with(&socket, &key, &PairingCode::generate().unwrap()).await.err().unwrap();
            assert_eq!(e.code(), "wrong_pairing_code", "attempt {i}: {e}");
        }
        let e = pair_with(&socket, &key, &right).await.err().unwrap();
        assert_eq!(e.code(), "no_pairing_code", "the fifth wrong attempt spent the code: {e}");
    });
    assert!(partnerit_core::admin::list(&core.data).is_empty());
    assert!(records(&core.data, "window_key_paired").is_empty());
    core.stop();
}

#[test]
fn a_pairing_while_a_window_is_attached_needs_its_confirmation() {
    let core = Core::start(Default::default());
    let attached = WindowKeyPair::generate().unwrap();
    core.list(&attached.public());
    let socket = core.socket();
    let newcomer = WindowKeyPair::generate().unwrap();
    rt::block_on(async {
        let (_, window, mut questions) = link(&socket, &attached).await.unwrap();

        // Declined in the attached window: the newcomer is refused and its key is not listed.
        let code = partnerit_core::admin::pair(&state_dir(&core)).unwrap();
        let s = socket.clone();
        let nk = WindowKeyPair::from_secret_bytes(&newcomer.secret_bytes());
        let pairing = tokio::spawn(async move { pair_with(&s, &nk, &code).await.map(|(w, ..)| w) });
        let q = match timeout(Duration::from_secs(10), questions.recv()).await.unwrap().unwrap() {
            QuestionEvent::Asked(q) => q,
            other => panic!("{other:?}"),
        };
        assert_eq!(q.kind, "pairing");
        let payload: Value = serde_json::from_str(q.payload.get()).unwrap();
        assert_eq!((payload["key"].as_str(), payload["window"].as_str(), payload["transport"].as_str()), (Some(newcomer.public().to_text().as_str()), Some("window-test"), Some("local")));
        // Neither a client without a handshake nor the pairing window itself can answer it.
        let refusal = without_handshake(&socket, &q.id).await;
        assert_eq!(refusal["code"], "malformed_handshake");
        assert!(!pairing.is_finished(), "still waiting for the attached window");
        window.answer(&q.id, "decline", None).unwrap();
        let e = pairing.await.unwrap().err().unwrap();
        assert_eq!(e.code(), "pairing_declined", "{e}");
        assert!(partnerit_core::admin::list(&core.data).iter().all(|e| e.key != newcomer.public()));
        assert!(!window.is_closed());

        // Confirmed: the newcomer is paired and welcomed, the pairing is an audit record and the newcomer's welcome
        // lists it.
        let code = partnerit_core::admin::pair(&state_dir(&core)).unwrap();
        let s = socket.clone();
        let nk = WindowKeyPair::from_secret_bytes(&newcomer.secret_bytes());
        let pairing = tokio::spawn(async move { pair_with(&s, &nk, &code).await.map(|(w, end, _)| (w, end)) });
        let q = match timeout(Duration::from_secs(10), questions.recv()).await.unwrap().unwrap() {
            QuestionEvent::Asked(q) => q,
            other => panic!("{other:?}"),
        };
        window.answer(&q.id, "confirm", None).unwrap();
        let (welcomed, _newcomer_end) = pairing.await.unwrap().expect("paired after the confirmation");
        assert!(welcomed.paired);
        assert!(welcomed.key_changes.iter().any(|c| c.event == "window_key_paired" && c.key == newcomer.public().to_text() && c.by == "confirmed"));
        assert!(partnerit_core::admin::list(&core.data).iter().any(|e| e.key == newcomer.public()));
        let rec = records(&core.data, "window_key_paired");
        assert_eq!(rec.len(), 1, "{rec:?}");
        assert_eq!(rec[0]["data"]["key"], newcomer.public().to_text(), "the key is recorded as it is: {}", rec[0]);
        assert_eq!(rec[0]["data"]["by"], "confirmed");
        assert!(rec[0]["data"]["context"]["core"].is_object(), "the core's identity: {}", rec[0]);

        // The first window links again: its welcome shows the pairing it confirmed, and a third look shows nothing.
        let (welcomed, _w, _q) = link(&socket, &attached).await.unwrap();
        assert!(welcomed.key_changes.iter().any(|c| c.key == newcomer.public().to_text()), "{:?}", welcomed.key_changes);
        let (welcomed, _w2, _q2) = link(&socket, &attached).await.unwrap();
        assert!(welcomed.key_changes.is_empty(), "{:?}", welcomed.key_changes);
    });
    core.stop();
}

#[test]
fn a_revoked_key_is_refused_and_its_link_closed() {
    let core = Core::start(Default::default());
    let revoked = WindowKeyPair::generate().unwrap();
    let other = WindowKeyPair::generate().unwrap();
    core.list(&revoked.public());
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, _q) = link(&socket, &revoked).await.unwrap();
        let removed = partnerit_core::admin::revoke(&core.data, &revoked.public().to_text()[..12]).unwrap().expect("listed");
        assert_eq!(removed.key, revoked.public());
        timeout(Duration::from_secs(10), window.closed()).await.expect("the core closes the revoked window's link");
        let e = link(&socket, &revoked).await.err().unwrap();
        assert_eq!(e.code(), "window_key_not_accepted", "{e}");
        let rec = records(&core.data, "window_key_revoked");
        assert_eq!(rec.len(), 1, "{rec:?}");
        assert_eq!(rec[0]["data"]["by"], "command");

        // The next window to attach is shown the revocation.
        std::fs::write(core.data.join(partnerit_core::authorized::FILE), format!("{} other\n", other.public().to_text())).unwrap();
        let (welcomed, _w, _q) = link(&socket, &other).await.unwrap();
        assert!(welcomed.key_changes.iter().any(|c| c.event == "window_key_revoked" && c.key == revoked.public().to_text()), "{:?}", welcomed.key_changes);
    });
    core.stop();
}

#[test]
fn a_window_revokes_its_own_key_over_its_link() {
    let core = Core::start(Default::default());
    let leaving = WindowKeyPair::generate().unwrap();
    let staying = WindowKeyPair::generate().unwrap();
    std::fs::write(core.data.join(partnerit_core::authorized::FILE), format!("{} leaving\n{} staying\n", leaving.public().to_text(), staying.public().to_text())).unwrap();
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, _q) = link(&socket, &leaving).await.unwrap();
        let null = serde_json::value::RawValue::from_string("null".into()).unwrap();
        let answer = window.call("core_window_unpair", &null).await.expect("answered before the link closes");
        assert_eq!(serde_json::from_str::<Value>(answer.get()).unwrap(), json!({ "revoked": true }));
        timeout(Duration::from_secs(10), window.closed()).await.expect("the core closes the link of the revoked key");
        assert_eq!(link(&socket, &leaving).await.err().unwrap().code(), "window_key_not_accepted");
        assert!(partnerit_core::admin::list(&core.data).iter().all(|e| e.key != leaving.public()), "only the link's own key leaves");
        assert!(partnerit_core::admin::list(&core.data).iter().any(|e| e.key == staying.public()));
        let rec = records(&core.data, "window_key_revoked");
        assert_eq!(rec.len(), 1, "{rec:?}");
        assert_eq!(rec[0]["data"]["by"], "window");
        let (welcomed, _w, _q) = link(&socket, &staying).await.unwrap();
        assert!(welcomed.key_changes.iter().any(|c| c.event == "window_key_revoked" && c.by == "window" && c.key == leaving.public().to_text()), "{:?}", welcomed.key_changes);
    });
    core.stop();
}

#[test]
fn a_window_on_this_computer_pairs_by_itself() {
    let core = Core::start(Default::default());
    let socket = core.socket();
    let key = WindowKeyPair::generate().unwrap();
    rt::block_on(async {
        let (welcomed, _end, _q) = link_local(&socket, &state_dir(&core), &hello(&key), Options::default()).await.expect("paired and linked");
        assert!(welcomed.paired);
        assert_eq!(welcomed.transport, Transport::Local);
        assert!(welcomed.key_changes.iter().any(|c| c.by == "pairing"), "no window was attached, so nobody confirmed: {:?}", welcomed.key_changes);
    });
    assert_eq!(partnerit_core::admin::list(&core.data)[0].key, key.public());
    assert_eq!(records(&core.data, "window_key_paired").len(), 1);
    core.stop();
}
