use super::*;
use std::io::{Read as _, Write as _};

const AUTHORIZE: &str = "https://login.example.test/common/oauth2/v2.0/authorize?client_id=x&state=FAKE-STATE&login_hint=tester%40example.test&prompt=select_account";
const HOSTILE: &str = "</script><script>alert(1)</script>\"'&\u{2028}\u{2029}{{authorize}}{{nonce}}";

fn texts(text: &str) -> Texts {
    Texts::read(serde_json::json!({ "lang": "pl", "texts": { "readyTitle": text } })).unwrap()
}

fn page(linger: Duration) -> Page {
    Page::start_for(&texts("Sign in"), "srv01", AUTHORIZE, linger).unwrap()
}

/// `127.0.0.1:<port>` and the path of the page, without its fragment.
fn parts(page: &Page) -> (String, String) {
    let url = Url::parse(page.url()).unwrap();
    (format!("127.0.0.1:{}", url.port().unwrap()), url.path().to_string())
}

/// Sends `request` as it is and returns all of the answer. The end may be a reset, for a request that was not read to its end.
fn raw(host: &str, request: &str) -> String {
    let mut s = std::net::TcpStream::connect(host).unwrap();
    s.set_read_timeout(Some(REQUEST_TIME * 3)).unwrap();
    let _ = s.write_all(request.as_bytes());
    let mut got = Vec::new();
    let _ = s.read_to_end(&mut got);
    String::from_utf8(got).unwrap()
}

fn get(host: &str, path: &str) -> String {
    raw(host, &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"))
}

fn status(answer: &str) -> &str {
    answer.split(' ').nth(1).unwrap_or("none")
}

fn body(answer: &str) -> &str {
    answer.split_once("\r\n\r\n").unwrap().1
}

#[test]
fn only_a_get_for_the_page_or_its_state_at_this_address_is_answered() {
    let page = page(LINGER);
    let (host, path) = parts(&page);
    assert!(path.len() >= 24 && path.ends_with('/'), "{path}");
    assert_ne!(path, parts(&self::page(LINGER)).1, "each sign-in has its own path");
    assert_eq!(status(&get(&host, &path)), "200");
    assert_eq!(body(&get(&host, &format!("{path}state"))), r#"{"state":"waiting"}"#);

    let other = format!("/{}/", "A".repeat(path.len() - 2));
    for wrong in ["/", "/favicon.ico", "/state", &other, &format!("{other}state"), path.trim_end_matches('/'), &format!("{path}x"), &format!("{path}?a"), &format!("{path}state/"), &format!("http://{host}{path}")] {
        let answer = get(&host, wrong);
        assert_eq!((status(&answer), body(&answer)), ("404", ""), "{wrong}");
    }
    let port = host.split_once(':').unwrap().1;
    for headers in ["", "Host: evil.example\r\n", &format!("Host: evil.example:{port}\r\n"), &format!("Host: localhost:{port}\r\n"), "Host: 127.0.0.1\r\n", &format!("Host: {host}\r\nHost: evil.example\r\n"), &format!("X-Host: {host}\r\n")] {
        let answer = raw(&host, &format!("GET {path} HTTP/1.1\r\n{headers}\r\n"));
        assert_eq!((status(&answer), body(&answer)), ("403", ""), "{headers}");
    }
    for method in ["POST", "HEAD", "OPTIONS", "PUT", "get"] {
        let answer = raw(&host, &format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        assert_eq!((status(&answer), body(&answer)), ("405", ""), "{method}");
    }
    assert_eq!(status(&raw(&host, "nonsense\r\n\r\n")), "400");
}

#[test]
fn the_headers_keep_the_page_to_itself_and_do_not_cut_it_off_from_its_tab() {
    let page = page(LINGER);
    let (host, path) = parts(&page);
    let answers = [get(&host, &path), get(&host, &path), get(&host, &format!("{path}state")), get(&host, "/")];
    for answer in &answers {
        let head = answer.split("\r\n\r\n").next().unwrap();
        for header in ["Cache-Control: no-store", "Referrer-Policy: no-referrer", "X-Content-Type-Options: nosniff", "default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"] {
            assert!(head.contains(header), "{header}: {head}");
        }
        assert!(!head.to_lowercase().contains("cross-origin-opener-policy") && !head.contains("unsafe"), "{head}");
    }
    let nonce = |answer: &str| answer.split_once("script-src 'nonce-").unwrap().1.split('\'').next().unwrap().to_string();
    let n = nonce(&answers[0]);
    assert_ne!(n, nonce(&answers[1]), "a nonce is used once");
    assert!(answers[0].contains(&format!("style-src 'nonce-{n}'; script-src 'nonce-{n}'; connect-src 'self'")));
    assert!(body(&answers[0]).contains(&format!("<script nonce=\"{n}\">")) && body(&answers[0]).contains(&format!("<style nonce=\"{n}\">")));
}

#[test]
fn hostile_values_stay_values() {
    let authorize = "https://login.example.test/a'b?x=\"><script>&y='z";
    let page = Page::start(&texts(HOSTILE), HOSTILE, authorize).unwrap();
    let (host, path) = parts(&page);
    let answer = get(&host, &path);
    let shown = body(&answer);
    assert_eq!(shown.matches("<script").count(), HTML.matches("<script").count(), "{shown}");
    assert_eq!(shown.matches("</script").count(), 1);
    assert!(shown.contains("&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;&amp;\u{2028}\u{2029}{{authorize}}{{nonce}}"), "{shown}");
    let json = shown.split_once("const texts = ").unwrap().1.lines().next().unwrap();
    assert!(json.is_ascii() && !json.contains(['<', '>', '&']), "{json}");
    assert_eq!(serde_json::from_str::<Value>(json).unwrap()["readyTitle"], HOSTILE);
    assert!(shown.contains("<html lang=\"pl\">"));
    let href = shown.split_once("href=\"").unwrap().1.split('"').next().unwrap();
    assert!(!href.contains(['<', '>', '\'']) && href.starts_with("https://login.example.test/a"), "{href}");
}

/// Also for the page that takes this one's place.
#[test]
fn the_page_has_every_placeholder_and_no_other() {
    let names = std::cell::RefCell::new(Vec::new());
    fill(HTML, |name| {
        names.borrow_mut().push(name.to_string());
        Some(String::new())
    });
    let mut names = names.into_inner();
    names.sort();
    names.dedup();
    assert_eq!(names, ["authorize", "computer", "lang", "nonce", "texts"]);
}

#[test]
fn the_account_is_only_in_the_fragment_and_the_page_puts_it_back() {
    let page = page(LINGER);
    let (host, path) = parts(&page);
    assert!(page.url().ends_with("/#login_hint=tester%40example.test"), "{}", page.url());
    let answer = get(&host, &path);
    assert!(!answer.contains("tester") && answer.contains("state=FAKE-STATE&amp;prompt=select_account"), "{answer}");
    assert!(HTML.contains("location.hash") && HTML.contains("'login_hint'"), "the page's script takes the account from the fragment");
}

#[test]
fn texts_that_are_not_the_windows_are_refused() {
    use serde_json::json;
    let long = "x".repeat(MAX_TEXT + 1);
    let many: BTreeMap<String, &str> = (0..=MAX_TEXTS).map(|n| (n.to_string(), "x")).collect();
    for wrong in [json!(null), json!({}), json!({ "lang": "en" }), json!({ "lang": "de", "texts": {} }), json!({ "lang": "en\"", "texts": {} }), json!({ "lang": "en", "texts": { "a": 1 } }),
        json!({ "lang": "en", "texts": { "a": { "b": "c" } } }), json!({ "lang": "en", "texts": { "a": long } }), json!({ "lang": "en", "texts": { long.clone(): "a" } }), json!({ "lang": "en", "texts": many })] {
        assert!(Texts::read(wrong.clone()).is_none(), "{wrong}");
    }
    assert!(Page::start(&texts("a"), "srv01", "not an address").is_err());
}

#[test]
fn the_state_is_told_for_a_while_after_the_end_and_then_the_port_is_closed() {
    let linger = Duration::from_millis(1500);
    for done in [true, false] {
        let page = page(linger);
        let (host, path) = parts(&page);
        std::thread::sleep(linger + Duration::from_millis(500));
        assert!(get(&host, &format!("{path}state")).ends_with(r#"{"state":"waiting"}"#), "it lives as long as the sign-in waits");
        if done {
            page.done();
        }
        drop(page);
        let want = if done { r#"{"state":"done"}"# } else { r#"{"state":"ended"}"# };
        assert!(get(&host, &format!("{path}state")).ends_with(want), "{want}");
        let gone = (0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            std::net::TcpStream::connect(&host).is_err()
        });
        assert!(gone, "the port is closed");
    }
}

#[test]
fn a_long_or_a_slow_request_gets_nothing_and_does_not_keep_others_out() {
    let page = page(LINGER);
    let (host, path) = parts(&page);
    assert_eq!(raw(&host, &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nX: {}\r\n\r\n", "a".repeat(MAX_REQUEST))), "");
    // As many as there are places, all silent: the next one waits until they are cut off.
    let mut silent: Vec<_> = (0..MAX_CONNECTIONS).map(|_| std::net::TcpStream::connect(&host).unwrap()).collect();
    silent[0].write_all(b"GET / HTTP/1.1\r\n").unwrap();
    let from = std::time::Instant::now();
    assert_eq!(status(&get(&host, &path)), "200");
    assert!(from.elapsed() >= REQUEST_TIME - Duration::from_secs(1), "no more than the places at a time: {:?}", from.elapsed());
}
