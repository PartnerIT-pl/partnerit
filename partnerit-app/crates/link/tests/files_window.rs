//! The window's helpers for files (`files::put_file`, `files::get_file`) against a core that does what the program does:
//! progress, the upload's id, the refusals before a byte is sent, a replacement that must be confirmed, and a download
//! the core ends early.

mod common;

use partnerit_link::files::{self, receive_file, send_file, MAX_FILE_BYTES};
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

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn names_in(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect()
}

/// A core that takes every `files.put` into `dir` and answers its verdict, and serves `files.get` from `served`.
fn serve_files(mut requests: Requests, dir: std::path::PathBuf, served: Option<(String, Vec<u8>)>) {
    tokio::spawn(async move {
        let mut n = 0;
        while let Some(request) = requests.recv().await {
            match request {
                Request::Put(open) => {
                    n += 1;
                    let p: serde_json::Value = serde_json::from_str(open.params.get()).unwrap();
                    let size = p["size"].as_u64().unwrap();
                    let path = dir.join(format!("{n}-{}", p["name"].as_str().unwrap()));
                    let mut s = open.accept(&raw(&format!(r#"{{"id":"u{n}"}}"#)));
                    match receive_file(&mut s.receiver, &path, size, &mut |_| {}).await {
                        Ok(()) => s.sender.close(Some(&json!({"ok": true}))),
                        Err(e) => s.sender.close(Some(&json!({"ok": false, "error": e.code()}))),
                    }
                }
                Request::Get(open) => match &served {
                    Some((name, bytes)) => {
                        let source = dir.join("served.bin");
                        std::fs::write(&source, bytes).unwrap();
                        let s = open.accept(&raw(&format!(r#"{{"name":"{name}","size":{}}}"#, bytes.len())));
                        send_file(&s.sender, &source, bytes.len() as u64, &mut |_| {}).await.unwrap();
                        s.sender.close(Some(&json!({"ok": true})));
                    }
                    None => open.refuse("file_not_found", json!({})),
                },
                _ => {}
            }
        }
    });
}

#[tokio::test]
async fn the_window_puts_a_file_and_reports_progress_and_the_upload_id() {
    let (_core, requests, window, _q) = pair().await;
    let dir = tempfile::tempdir().unwrap();
    let theirs = tempfile::tempdir().unwrap();
    serve_files(requests, theirs.path().to_path_buf(), None);
    let source = dir.path().join("notes.txt");
    let data = sample(700_000);
    std::fs::write(&source, &data).unwrap();
    let mut seen = Vec::new();
    let put = timeout(Duration::from_secs(10), files::put_file(&window, "ai-web-x", &source, &mut |n| seen.push(n))).await.unwrap().unwrap();
    assert_eq!((put.id.as_str(), put.name.as_str(), put.size), ("u1", "notes.txt", 700_000));
    assert_eq!(*seen.last().unwrap(), 700_000);
    assert!(seen.windows(2).all(|w| w[0] < w[1]), "progress grows");
    assert!(std::fs::read(theirs.path().join("1-notes.txt")).unwrap() == data);
}

#[tokio::test]
async fn the_window_refuses_what_the_core_would_before_it_asks() {
    let (_core, requests, window, _q) = pair().await;
    let dir = tempfile::tempdir().unwrap();
    serve_files(requests, dir.path().to_path_buf(), None);
    // A directory is not a file; a missing file is a local error; a file above the limit is refused without any byte
    // (a sparse file of that size).
    let e = files::put_file(&window, "s", dir.path(), &mut |_| {}).await.unwrap_err();
    assert_eq!(e.code, "not_a_file");
    let e = files::put_file(&window, "s", &dir.path().join("missing"), &mut |_| {}).await.unwrap_err();
    assert_eq!(e.code, "transfer_local_error");
    let huge = dir.path().join("huge.bin");
    std::fs::File::create(&huge).unwrap().set_len(MAX_FILE_BYTES + 1).unwrap();
    let e = files::put_file(&window, "s", &huge, &mut |_| {}).await.unwrap_err();
    assert_eq!((e.code.as_str(), &e.data["limit"]), ("file_too_large", &json!(MAX_FILE_BYTES)));
}

/// The saved file carries the system's mark of a download (Linux has none).
fn assert_marked(file: &std::path::Path) {
    #[cfg(windows)]
    assert!(std::fs::read_to_string(format!("{}:Zone.Identifier", file.display())).unwrap().contains("ZoneId=3"));
    #[cfg(target_os = "macos")]
    assert!(std::process::Command::new("/usr/bin/xattr").args(["-p", "com.apple.quarantine"]).arg(file).status().unwrap().success());
    let _ = file;
}

#[tokio::test]
async fn the_window_fetches_a_download_and_confirms_a_replacement() {
    let (_core, requests, window, _q) = pair().await;
    let theirs = tempfile::tempdir().unwrap();
    let data = sample(300_000);
    serve_files(requests, theirs.path().to_path_buf(), Some(("report.pdf".into(), data.clone())));
    let mine = tempfile::tempdir().unwrap();
    let dest = mine.path().join("saved.pdf");
    let mut last = 0;
    let got = timeout(Duration::from_secs(10), files::get_file(&window, "ai-web-x", "d1", &dest, false, &mut |n| last = n)).await.unwrap().unwrap();
    assert_eq!((got.name.as_str(), got.size, last), ("report.pdf", 300_000, 300_000));
    assert!(std::fs::read(&dest).unwrap() == data);
    assert_marked(&dest);
    // Onto the same name again: refused unless the person confirmed the replacement.
    let e = files::get_file(&window, "ai-web-x", "d1", &dest, false, &mut |_| {}).await.unwrap_err();
    assert_eq!(e.code, "destination_exists");
    files::get_file(&window, "ai-web-x", "d1", &dest, true, &mut |_| {}).await.unwrap();
    assert_eq!(names_in(mine.path()), vec!["saved.pdf".to_string()]);
}

#[tokio::test]
async fn a_core_without_that_download_refuses_it() {
    let (_core, requests, window, _q) = pair().await;
    let theirs = tempfile::tempdir().unwrap();
    serve_files(requests, theirs.path().to_path_buf(), None);
    let mine = tempfile::tempdir().unwrap();
    let e = files::get_file(&window, "ai-web-x", "d9", &mine.path().join("x"), false, &mut |_| {}).await.unwrap_err();
    assert_eq!(e.code, "file_not_found");
    assert!(names_in(mine.path()).is_empty());
}

#[tokio::test]
async fn a_core_that_ends_a_download_early_leaves_the_window_no_file() {
    let (_core, mut requests, window, _q) = pair().await;
    let server = tokio::spawn(async move {
        let Some(Request::Get(open)) = timeout(Duration::from_secs(5), requests.recv()).await.unwrap() else { panic!() };
        let s = open.accept(&raw(r#"{"name":"cut.bin","size":1000000}"#));
        s.sender.write(&sample(100_000)).await.unwrap();
        s.sender.close(Some(&json!({"ok": false, "error": "transfer_local_error"})));
    });
    let mine = tempfile::tempdir().unwrap();
    let e = files::get_file(&window, "ai-web-x", "d1", &mine.path().join("cut.bin"), false, &mut |_| {}).await.unwrap_err();
    assert_eq!(e.code, "transfer_interrupted");
    server.await.unwrap();
    assert!(names_in(mine.path()).is_empty());
}
