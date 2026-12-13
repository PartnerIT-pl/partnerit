//! Files over the link: both directions, the size limit, the refusal of a request, and an interrupted transfer that
//! leaves no partial file.

mod common;

use partnerit_link::files::{check_size, receive_file, send_file, part_path, TransferError, MAX_FILE_BYTES};
use partnerit_link::*;
use serde_json::json;
use serde_json::value::RawValue;
use std::time::Duration;
use tokio::time::timeout;

fn raw(s: &str) -> Box<RawValue> {
    RawValue::from_string(s.to_string()).unwrap()
}

async fn pair() -> (CoreEnd, Requests, WindowEnd, Questions) {
    let (a, b) = tokio::io::duplex(256 * 1024);
    let (core_r, core_w) = tokio::io::split(a);
    let (window_r, window_w) = tokio::io::split(b);
    common::open(core_r, core_w, window_r, window_w, Options::default(), Options::default()).await
}

async fn next_request(r: &mut Requests) -> Request {
    timeout(Duration::from_secs(5), r.recv()).await.expect("a request in time").expect("the link is open")
}

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn no_leftovers(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect()
}

#[tokio::test]
async fn a_file_goes_to_the_core_in_pieces_and_the_core_reports_the_verdict() {
    let (_core, mut requests, window, _q) = pair().await;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    let dest = dir.path().join("received.bin");
    // Larger than the credit window: the sender has to wait for the receiver's CREDIT.
    let data = sample(3 * 1024 * 1024 + 17);
    std::fs::write(&source, &data).unwrap();
    let size = data.len() as u64;

    let received = dest.clone();
    let server = tokio::spawn(async move {
        let Request::Put(open) = next_request(&mut requests).await else { panic!("a put") };
        assert_eq!(open.params.get(), format!(r#"{{"session":"s1","name":"source.bin","size":{size}}}"#));
        let mut s = open.accept(&raw(r#"{"id":"u1"}"#));
        receive_file(&mut s.receiver, &received, size, &mut |_| {}).await.unwrap();
        s.sender.close(Some(&json!({"ok": true, "id": "u1"})));
    });
    let params = raw(&format!(r#"{{"session":"s1","name":"source.bin","size":{size}}}"#));
    let (result, stream) = window.files_put(&params).await.unwrap();
    assert_eq!(result.get(), r#"{"id":"u1"}"#);
    let ByteStream { sender, mut receiver } = stream;
    send_file(&sender, &source, size, &mut |_| {}).await.unwrap();
    // The verdict is the core's CLOSE.
    let StreamItem::Closed(CloseReason::Closed(Some(verdict))) = timeout(Duration::from_secs(10), receiver.recv()).await.unwrap().unwrap() else { panic!("a verdict") };
    assert_eq!(verdict, json!({"ok": true, "id": "u1"}));
    server.await.unwrap();
    assert!(std::fs::read(&dest).unwrap() == data, "the bytes arrived intact");
    assert!(!part_path(&dest).exists());
}

#[tokio::test]
async fn a_file_comes_from_the_core_in_pieces() {
    let (_core, mut requests, window, _q) = pair().await;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("download.bin");
    let dest = dir.path().join("saved.bin");
    let data = sample(2 * 1024 * 1024 + 5);
    std::fs::write(&source, &data).unwrap();
    let size = data.len() as u64;

    let server = tokio::spawn(async move {
        let Request::Get(open) = next_request(&mut requests).await else { panic!("a get") };
        let s = open.accept(&raw(&format!(r#"{{"name":"download.bin","size":{size}}}"#)));
        send_file(&s.sender, &source, size, &mut |_| {}).await.unwrap();
        s.sender.close(Some(&json!({"ok": true})));
    });
    let (result, stream) = window.files_get(&raw(r#"{"session":"s1","id":"d1"}"#)).await.unwrap();
    assert_eq!(result.get(), format!(r#"{{"name":"download.bin","size":{size}}}"#));
    let ByteStream { sender: _sender, mut receiver } = stream;
    timeout(Duration::from_secs(10), receive_file(&mut receiver, &dest, size, &mut |_| {})).await.unwrap().unwrap();
    server.await.unwrap();
    assert!(std::fs::read(&dest).unwrap() == data);
    assert_eq!(no_leftovers(dir.path()).len(), 2, "no temporary file stays");
}

#[tokio::test]
async fn a_part_file_a_crashed_window_left_is_replaced_by_the_next_transfer() {
    let (_core, mut requests, window, _q) = pair().await;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("download.bin");
    let dest = dir.path().join("saved.bin");
    let data = sample(300_000);
    std::fs::write(&source, &data).unwrap();
    // What a window that crashed in the middle of an earlier transfer to `dest` left behind.
    std::fs::write(part_path(&dest), b"half a file of the crashed transfer").unwrap();
    let size = data.len() as u64;

    let server = tokio::spawn(async move {
        let Request::Get(open) = next_request(&mut requests).await else { panic!("a get") };
        let s = open.accept(&raw(&format!(r#"{{"name":"download.bin","size":{size}}}"#)));
        send_file(&s.sender, &source, size, &mut |_| {}).await.unwrap();
        s.sender.close(Some(&json!({"ok": true})));
    });
    let (_result, stream) = window.files_get(&raw(r#"{"session":"s1","id":"d1"}"#)).await.unwrap();
    let ByteStream { sender: _sender, mut receiver } = stream;
    timeout(Duration::from_secs(10), receive_file(&mut receiver, &dest, size, &mut |_| {})).await.unwrap().unwrap();
    server.await.unwrap();
    assert!(std::fs::read(&dest).unwrap() == data);
    assert!(!part_path(&dest).exists(), "the stale part file is gone");
}

#[tokio::test]
async fn a_transfer_the_sender_abandons_leaves_no_file() {
    let (_core, mut requests, window, _q) = pair().await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("half.bin");
    let size = 1_000_000u64;

    let received = dest.clone();
    let server = tokio::spawn(async move {
        let Request::Put(open) = next_request(&mut requests).await else { panic!() };
        let mut s = open.accept(&raw("{}"));
        let outcome = receive_file(&mut s.receiver, &received, size, &mut |_| {}).await;
        // The part file is gone as soon as the receiver has given up.
        assert!(!part_path(&received).exists());
        outcome
    });
    let (_, stream) = window.files_put(&raw(r#"{"session":"s1","name":"half.bin","size":1000000}"#)).await.unwrap();
    // Half of the file, then the window leaves.
    stream.sender.write(&sample(500_000)).await.unwrap();
    stream.sender.close(None);
    let outcome = timeout(Duration::from_secs(5), server).await.unwrap().unwrap();
    assert_eq!(outcome, Err(TransferError::Interrupted));
    assert_eq!(outcome.unwrap_err().code(), "transfer_interrupted");
    assert!(no_leftovers(dir.path()).is_empty(), "neither the file nor its part: {:?}", no_leftovers(dir.path()));
}

#[tokio::test]
async fn a_link_that_ends_during_a_transfer_leaves_no_file() {
    let (core, mut requests, window, _q) = pair().await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("cut.bin");

    let received = dest.clone();
    let server = tokio::spawn(async move {
        let Request::Put(open) = next_request(&mut requests).await else { panic!() };
        let mut s = open.accept(&raw("{}"));
        receive_file(&mut s.receiver, &received, 1_000_000, &mut |_| {}).await
    });
    let (_, stream) = window.files_put(&raw(r#"{"session":"s1","name":"cut.bin","size":1000000}"#)).await.unwrap();
    stream.sender.write(&sample(100_000)).await.unwrap();
    // Wait until the core has begun to receive, then break the link.
    tokio::time::sleep(Duration::from_millis(200)).await;
    core.close();
    assert_eq!(timeout(Duration::from_secs(5), server).await.unwrap().unwrap(), Err(TransferError::Interrupted));
    assert!(no_leftovers(dir.path()).is_empty());
}

#[tokio::test]
async fn more_bytes_than_stated_end_the_transfer_without_a_file() {
    let (_core, mut requests, window, _q) = pair().await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("big.bin");

    let received = dest.clone();
    let server = tokio::spawn(async move {
        let Request::Put(open) = next_request(&mut requests).await else { panic!() };
        let mut s = open.accept(&raw("{}"));
        receive_file(&mut s.receiver, &received, 1000, &mut |_| {}).await
    });
    let (_, stream) = window.files_put(&raw(r#"{"session":"s1","name":"big.bin","size":1000}"#)).await.unwrap();
    stream.sender.write(&sample(5000)).await.unwrap();
    assert_eq!(timeout(Duration::from_secs(5), server).await.unwrap().unwrap(), Err(TransferError::TooMuch));
    assert!(no_leftovers(dir.path()).is_empty());
}

#[tokio::test]
async fn a_request_the_core_refuses_comes_back_with_its_code_and_a_file_above_the_limit_is_refused() {
    assert!(check_size(MAX_FILE_BYTES + 1).is_err());
    let (_core, mut requests, window, _q) = pair().await;
    let server = tokio::spawn(async move {
        let Request::Put(open) = next_request(&mut requests).await else { panic!() };
        open.refuse("file_too_large", json!({"limit": MAX_FILE_BYTES}));
    });
    let params = raw(&format!(r#"{{"session":"s1","name":"huge.bin","size":{}}}"#, MAX_FILE_BYTES + 1));
    let Err(CallError::Api { code, data }) = window.files_put(&params).await.map(|(r, _)| r) else { panic!("a refusal") };
    assert_eq!(code, "file_too_large");
    assert_eq!(data, json!({"limit": MAX_FILE_BYTES}));
    server.await.unwrap();
}

#[tokio::test]
async fn an_empty_file_travels() {
    let (_core, mut requests, window, _q) = pair().await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("empty.txt");
    let received = dest.clone();
    let server = tokio::spawn(async move {
        let Request::Put(open) = next_request(&mut requests).await else { panic!() };
        let mut s = open.accept(&raw("{}"));
        receive_file(&mut s.receiver, &received, 0, &mut |_| {}).await.unwrap();
    });
    let _ = window.files_put(&raw(r#"{"session":"s1","name":"empty.txt","size":0}"#)).await.unwrap();
    server.await.unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), Vec::<u8>::new());
}
