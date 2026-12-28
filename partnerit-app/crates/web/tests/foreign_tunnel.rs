//! The local end of a session's tunnel is not used when another account of this computer listens there: no TLS greeting, no
//! byte (job-2hcv).
#![cfg(target_os = "linux")]

#[path = "../../local-owner/tests/common/mod.rs"]
mod common;

use partnerit_web::route::LocalEnd;
use std::time::Duration;

#[test]
fn a_local_end_of_another_account_gets_nothing() {
    let Some(mut other) = common::Foreign::start("web") else { return };
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    other.listen(port);
    let e = partnerit_web::tls::fetch_certificate_via("panel.example.test", 443, Some(&LocalEnd::Tcp(port)), partnerit_web::tls::Connection::Page, Duration::from_secs(2)).unwrap_err();
    assert_eq!(other.received(), "received 0", "{e}");
    assert!(e.contains("user id 12345"), "{e}");
}
