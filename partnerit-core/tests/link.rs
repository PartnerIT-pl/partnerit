//! The whole core in the test's process: only a listed window key gets a link, commands run by name over it, and a
//! terminal of the core is a byte stream that carries more output than one credit window without losing any.

mod program;

use partnerit_link::{StreamItem, WindowKeyPair};
use partnerit_services::rt;
use program::*;
use serde_json::json;
use std::time::Duration;

#[test]
fn only_a_listed_window_key_gets_a_link() {
    let core = Core::start(Default::default());
    let listed = WindowKeyPair::generate().unwrap();
    let other = WindowKeyPair::generate().unwrap();
    core.list(&listed.public());
    let socket = core.socket();
    rt::block_on(async {
        // The refusal comes in place of the welcome: no command, event or question reaches that window.
        let e = link(&socket, &other).await.err().expect("an unlisted key is refused");
        assert!(matches!(e, partnerit_link::HandshakeError::Refused { .. }), "{e:?}");
        assert!(!core.program().window_attached());

        let (welcomed, window, _questions) = link(&socket, &listed).await.expect("a listed key is welcomed");
        let id = core.program().core();
        assert_eq!((welcomed.core.instance.as_str(), welcomed.core.host.as_str(), welcomed.core.account.as_str()), (id.instance.as_str(), id.host.as_str(), id.account.as_str()));
        assert!(core.program().window_attached());
        let status = call(&window, "tools_status", json!(null)).await;
        assert_eq!(status["state"], "ready", "{status}");
        let e = window.call("no_such_command", &raw("{}")).await.err().unwrap();
        assert!(matches!(&e, partnerit_link::CallError::Api { code, .. } if code == "unknown_command"), "{e:?}");

        // The key leaves the file: the next link is refused.
        std::fs::write(core.data.join(partnerit_core::authorized::FILE), "").unwrap();
        assert!(link(&socket, &listed).await.is_err());
    });
    core.stop();
}

#[test]
fn a_terminal_is_a_byte_stream_with_its_paint_first() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    const COUNT: usize = 1_500_000;
    rt::block_on(async {
        let (_, window, _questions) = link(&socket, &key).await.unwrap();
        // The program waits for a line of input, so every byte it prints comes after the attach.
        let script = format!("read go; head -c {COUNT} /dev/zero | tr '\\0' x; exit 3");
        let opened = call(&window, "terminal_open", json!({"request": {"argv": ["sh", "-c", script], "cols": 100, "rows": 30}})).await;
        let id = opened["id"].as_str().unwrap().to_string();
        let (result, stream) = window.attach(&serde_json::value::to_raw_value(&json!({"terminal": id})).unwrap()).await.unwrap();
        assert_eq!(result.get(), json!({"terminal": id}).to_string());
        let (sender, mut receiver) = (stream.sender, stream.receiver);
        let first = tokio::time::timeout(Duration::from_secs(10), receiver.recv()).await.unwrap().unwrap();
        assert!(matches!(first, StreamItem::Data(_)), "the paint comes first: {first:?}");
        sender.write(b"go\n").await.unwrap();
        let mut xs = 0usize;
        let closed = tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                match receiver.recv().await {
                    Some(StreamItem::Data(b)) => xs += b.iter().filter(|c| **c == b'x').count(),
                    Some(StreamItem::Closed(r)) => return r,
                    Some(_) => {}
                    None => panic!("the stream ended without CLOSE"),
                }
            }
        })
        .await
        .expect("the program's output and its end arrive");
        assert_eq!(xs, COUNT, "every byte of output arrived, once");
        let partnerit_link::CloseReason::Closed(Some(reason)) = closed else { panic!("{closed:?}") };
        assert_eq!(reason["exit_code"], 3, "{reason}");
    });
    core.stop();
}
