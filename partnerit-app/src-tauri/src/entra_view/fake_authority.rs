//! A fake of Microsoft's sign-in authority at 127.0.0.1, for the unit tests and the window's self-test. Its page signs the
//! "person" in by itself: a script leaves it after a moment, and the server's redirect carries the code, as Microsoft's
//! does. It checks PKCE and gives a visibly fake token. Not in a release build (`entra_view.rs`).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

pub const TOKEN: &str = "FAKE-ENTRA-ACCESS-TOKEN";
pub const CODE: &str = "FAKE-ENTRA-CODE";
/// The page's stay, long enough to read the window's title.
const PAGE_MS: u32 = 1500;

#[derive(Default)]
struct Seen {
    challenge: String,
}

/// Starts one that lives as long as the process; returns its port. `stays`: its page does not sign in by itself.
pub fn start(stays: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port at 127.0.0.1");
    let port = listener.local_addr().expect("bound").port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let seen = seen.clone();
            std::thread::spawn(move || serve(stream, port, stays, &seen));
        }
    });
    port
}

/// The self-test's authority, while one is set.
#[cfg(feature = "ui-selftest")]
static RUNNING: Mutex<Option<u16>> = Mutex::new(None);

#[cfg(feature = "ui-selftest")]
pub fn run(stays: bool) {
    *RUNNING.lock().unwrap() = Some(start(stays));
}

#[cfg(feature = "ui-selftest")]
pub fn running() -> Option<u16> {
    *RUNNING.lock().unwrap()
}

fn form(s: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(s.as_bytes()).into_owned().collect()
}

/// One request per connection.
fn serve(mut s: TcpStream, port: u16, stays: bool, seen: &Mutex<Seen>) {
    let mut got = Vec::new();
    let (head, body) = loop {
        let mut b = [0; 4096];
        match s.read(&mut b) {
            Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
            _ => return,
        }
        let text = String::from_utf8_lossy(&got).into_owned();
        let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
        let length = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
        if body.len() >= length {
            break (head.to_string(), body.to_string());
        }
    };
    let mut first = head.split_whitespace();
    let (method, target) = (first.next().unwrap_or_default(), first.next().unwrap_or_default());
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let (status, more, answer) = match (method, path) {
        ("GET", "/common/oauth2/v2.0/authorize") => {
            seen.lock().unwrap().challenge = form(query).remove("code_challenge").unwrap_or_default();
            let script = if stays { String::new() } else { format!("<script>setTimeout(() => location.assign('/signed-in' + location.search), {PAGE_MS})</script>") };
            ("200 OK", "Content-Type: text/html\r\n".to_string(), format!("<!doctype html><title>Fake sign-in</title><p>Fake sign-in page{script}"))
        }
        ("GET", "/signed-in") => {
            let state = form(query).remove("state").unwrap_or_default();
            ("302 Found", format!("Location: http://127.0.0.1:{port}/common/oauth2/nativeclient?code={CODE}&state={state}\r\n"), String::new())
        }
        ("POST", "/common/oauth2/v2.0/token") => {
            let f = form(&body);
            let proof = URL_SAFE_NO_PAD.encode(Sha256::digest(f.get("code_verifier").map(String::as_bytes).unwrap_or_default()));
            if f.get("code").map(String::as_str) == Some(CODE) && proof == seen.lock().unwrap().challenge {
                ("200 OK", String::new(), format!(r#"{{"token_type":"pop","access_token":"{TOKEN}","expires_in":3599}}"#))
            } else {
                ("400 Bad Request", String::new(), r#"{"error":"invalid_grant","error_codes":[53003]}"#.to_string())
            }
        }
        ("POST", "/common/oauth2/token") => ("200 OK", String::new(), r#"{"Nonce":"FAKE-ENTRA-NONCE"}"#.to_string()),
        _ => ("404 Not Found", String::new(), String::new()),
    };
    let _ = s.write_all(format!("HTTP/1.1 {status}\r\n{more}Content-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len()).as_bytes());
}
