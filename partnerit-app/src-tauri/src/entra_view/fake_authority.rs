//! A fake of Microsoft's sign-in authority at 127.0.0.1, for the unit tests and the window's self-test. Its page signs the
//! "person" in by itself after a moment, in one of the two ways Microsoft's pages end ([`Page`]). It ends at the redirect it was
//! asked for, checks PKCE and that the exchange names the same redirect, and gives a visibly fake token. Not in a release build (`entra_view.rs`).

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

/// How the page ends the sign-in.
#[derive(Clone, Copy, PartialEq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Page {
    /// It waits for a person.
    Stays,
    /// It sends a form, and the server's 302 carries the code.
    Post,
    /// Its script goes to the redirect address itself.
    Script,
}

#[derive(Default)]
struct Seen {
    challenge: String,
    redirect: String,
}

/// Starts one that lives as long as the process; returns its port.
pub fn start(page: Page) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port at 127.0.0.1");
    let port = listener.local_addr().expect("bound").port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let seen = seen.clone();
            std::thread::spawn(move || serve(stream, page, &seen));
        }
    });
    port
}

/// The self-test's authority, while one is set.
#[cfg(feature = "ui-selftest")]
static RUNNING: Mutex<Option<u16>> = Mutex::new(None);

#[cfg(feature = "ui-selftest")]
pub fn run(page: Page) {
    *RUNNING.lock().unwrap() = Some(start(page));
}

#[cfg(feature = "ui-selftest")]
pub fn running() -> Option<u16> {
    *RUNNING.lock().unwrap()
}

/// One `GET` at this computer, with all of its answer.
pub fn get(url: &str) -> String {
    let u = url::Url::parse(url).expect("an address");
    // Never another host, whatever the address says.
    assert_eq!(u.host_str(), Some("127.0.0.1"), "only this computer is asked");
    let port = u.port().expect("a port");
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("a server");
    s.write_all(format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n", &u[url::Position::BeforePath..url::Position::AfterQuery]).as_bytes()).expect("a request");
    let mut answer = String::new();
    s.read_to_string(&mut answer).expect("an answer");
    answer
}

/// What the link of the first page (`entra_page.rs`) opens once the page's script has put the account in, whatever the page's look.
pub fn through_the_first_page(url: &str) -> String {
    let answer = get(url);
    let at = answer.find("/common/oauth2/v2.0/authorize?").expect("Microsoft's address");
    let from = answer[..at].rfind(['"', '\'']).expect("an attribute") + 1;
    let href = &answer[from..];
    let href = href[..href.find(['"', '\'']).expect("the attribute's end")].replace("&amp;", "&");
    let mut to = url::Url::parse(&href).expect("an address");
    let account = form(url::Url::parse(url).expect("an address").fragment().unwrap_or_default());
    to.query_pairs_mut().extend_pairs(account);
    to.into()
}

/// Signs in at the page `url` as a browser with a person does, and returns the address at which it ends.
pub fn browse(url: &str) -> String {
    let page = url::Url::parse(url).expect("an address");
    // Never another host, whatever the address says.
    assert_eq!(page.host_str(), Some("127.0.0.1"), "only the fake authority is asked");
    let mut answer = String::new();
    for path in [page.path(), "/signed-in"] {
        let mut s = TcpStream::connect(("127.0.0.1", page.port().expect("a port"))).expect("the fake authority");
        s.write_all(format!("GET {path}?{} HTTP/1.1\r\n\r\n", page.query().unwrap_or_default()).as_bytes()).expect("a request");
        answer.clear();
        s.read_to_string(&mut answer).expect("an answer");
    }
    answer.lines().find_map(|l| l.strip_prefix("Location: ")).expect("a redirect").trim().to_string()
}

fn form(s: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(s.as_bytes()).into_owned().collect()
}

/// One request per connection.
fn serve(mut s: TcpStream, page: Page, seen: &Mutex<Seen>) {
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
            let mut asked = form(query);
            *seen.lock().unwrap() = Seen { challenge: asked.remove("code_challenge").unwrap_or_default(), redirect: asked.remove("redirect_uri").unwrap_or_default() };
            let leave = match page {
                Page::Stays => String::new(),
                Page::Post => "const f = document.forms[0]; f.action = '/signed-in' + location.search; f.submit()".to_string(),
                Page::Script => format!("location.assign('/common/oauth2/nativeclient?code={CODE}&state=' + new URLSearchParams(location.search).get('state'))"),
            };
            ("200 OK", "Content-Type: text/html\r\n".to_string(), format!("<!doctype html><title>Fake sign-in</title><p>Fake sign-in page<form method=post></form><script>setTimeout(() => {{ {leave} }}, {PAGE_MS})</script>"))
        }
        ("GET" | "POST", "/signed-in") => {
            let state = form(query).remove("state").unwrap_or_default();
            // As Microsoft: the host in lower case.
            let end = seen.lock().unwrap().redirect.replace("Microsoft.AAD.BrokerPlugin", "microsoft.aad.brokerplugin");
            ("302 Found", format!("Location: {end}?code={CODE}&state={state}\r\n"), String::new())
        }
        ("POST", "/common/oauth2/v2.0/token") => {
            let f = form(&body);
            let proof = URL_SAFE_NO_PAD.encode(Sha256::digest(f.get("code_verifier").map(String::as_bytes).unwrap_or_default()));
            let seen = seen.lock().unwrap();
            if f.get("code").map(String::as_str) == Some(CODE) && proof == seen.challenge && f.get("redirect_uri") == Some(&seen.redirect) {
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
