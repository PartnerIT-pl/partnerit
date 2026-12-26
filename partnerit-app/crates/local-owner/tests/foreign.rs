//! A tunnel's local port on which another account of this computer listens gets no byte (job-2hcv).
#![cfg(target_os = "linux")]

mod common;

use std::io::ErrorKind;
use std::time::Duration;

#[tokio::test]
async fn a_port_of_another_account_is_told_and_gets_nothing() {
    let Some(mut other) = common::Foreign::start("owner") else { return };
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    assert_eq!(partnerit_local_owner::taken(port), None, "nobody listens yet");
    other.listen(port);
    assert!(partnerit_local_owner::taken(port).is_some_and(|w| w.contains("user id 12345")));
    assert!(!partnerit_local_owner::listens(port), "another account's listener is not the tunnel's");
    let e = partnerit_local_owner::connect(port).await.unwrap_err();
    assert!(e.kind() == ErrorKind::PermissionDenied && e.to_string().contains("user id 12345"), "{e}");
    assert_eq!(other.received(), "received 0");
    let e = partnerit_local_owner::connect_blocking(port, Duration::from_secs(5)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PermissionDenied);
    assert_eq!(other.received(), "received 0");
}
