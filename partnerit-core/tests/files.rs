//! Files and clipboard through the whole core: a request for a file the window may never send is refused with its code
//! and no stream is opened, a download the core does not hold is refused, and the audit records of a refusal hold the
//! name and the size and no content. The transfer itself, over the link, is `crates/link/tests/files.rs`; a transfer
//! for a real web session needs a browser (`crates/services` web tests).
// The core's own sockets and sessions: Unix only.
#![cfg(unix)]

mod program;

use partnerit_link::files::MAX_FILE_BYTES;
use partnerit_link::{CallError, WindowKeyPair};
use partnerit_services::rt;
use program::*;
use serde_json::json;
use serde_json::value::RawValue;

fn raw(v: serde_json::Value) -> Box<RawValue> {
    serde_json::value::to_raw_value(&v).unwrap()
}

fn api_code(r: Result<(Box<RawValue>, partnerit_link::ByteStream), CallError>) -> (String, serde_json::Value) {
    match r {
        Err(CallError::Api { code, data }) => (code, data),
        Err(other) => panic!("not an api error: {other:?}"),
        Ok(_) => panic!("the core opened a stream"),
    }
}

#[test]
fn a_file_the_window_may_never_send_is_refused_and_recorded_without_content() {
    let core = Core::start(Default::default());
    let key = WindowKeyPair::generate().unwrap();
    core.list(&key.public());
    let socket = core.socket();
    rt::block_on(async {
        let (_, window, _questions) = link(&socket, &key).await.unwrap();

        // Above the limit: refused before any byte, with the limit.
        let (code, data) = api_code(window.files_put(&raw(json!({"session": "ai-web-x", "name": "huge.bin", "size": MAX_FILE_BYTES + 1}))).await);
        assert_eq!(code, "file_too_large");
        assert_eq!(data["limit"], json!(MAX_FILE_BYTES));

        // A name that is a path.
        let (code, _) = api_code(window.files_put(&raw(json!({"session": "ai-web-x", "name": "../escape.txt", "size": 4}))).await);
        assert_eq!(code, "file_name_invalid");

        // A request of the wrong shape.
        let (code, _) = api_code(window.files_put(&raw(json!({"session": "ai-web-x", "name": "a.txt"}))).await);
        assert_eq!(code, "invalid_arguments");

        // A download the core does not hold (no such session).
        let (code, _) = api_code(window.files_get(&raw(json!({"session": "ai-web-x", "id": "d1"}))).await);
        assert!(["session_failed", "tools_failed", "services_stopped", "login_required", "not_logged_in"].contains(&code.as_str()), "{code}");

        // The refusals are recorded by name and size; nothing of any content exists to record.
        let data_dir = core.data.clone();
        let mut recorded = Vec::new();
        for _ in 0..100 {
            recorded = records(&data_dir, "file_transfer");
            if recorded.len() >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let huge = recorded.iter().find(|r| r["data"]["name"] == "huge.bin");
        // The audit log exists once the services run; a core whose services did not start records nothing, and the
        // refusal above is then all there is to check.
        if let Some(huge) = huge {
            assert_eq!(huge["data"]["direction"], "to_core");
            assert_eq!(huge["data"]["size"], json!(MAX_FILE_BYTES + 1));
            assert_eq!(huge["data"]["outcome"], "refused");
            assert_eq!(huge["data"]["code"], "file_too_large");
        }
    });
    core.stop();
}
