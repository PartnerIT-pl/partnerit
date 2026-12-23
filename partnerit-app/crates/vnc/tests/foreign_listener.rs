//! A loopback port on which another account of this computer listens gets no connection from the client: no password
//! question, no byte. The other account is a container's: it shares this computer's network, so its listener is one of this
//! computer's sockets with the user id 12345 (named `partnerit-vnc-foreign-<pid>`, on 127.0.0.1 only, removed when the
//! test ends; the image is the one of `tigervnc.rs`). Without docker the test prints SKIP and passes.
#![cfg(target_os = "linux")]

use std::io::{BufRead as _, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use partnerit_vnc::{connect, ConnectError, ConnectOptions, CredentialAnswer, CredentialFuture, CredentialRequest, CredentialSource, Target};

const IMAGE: &str = "partnerit-vnc-tigervnc:test";
/// Prints its port, then for each connection what it received after offering an RFB version.
const LISTENER: &str = r#"
use IO::Socket::INET; $| = 1;
my $l = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 5) or die;
print $l->sockport, "\n";
while (my $c = $l->accept) { syswrite $c, "RFB 003.008\n"; my $b = ''; my $n = sysread($c, $b, 100); print "received ", ($n // 0), "\n"; }
"#;

struct Container(String, Child);

impl Drop for Container {
    fn drop(&mut self) {
        // Created by this test, removed by it.
        let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
        let _ = self.1.wait();
    }
}

struct Asked(AtomicUsize);

impl CredentialSource<CredentialRequest, CredentialAnswer> for Asked {
    fn credentials(&self, _: CredentialRequest) -> CredentialFuture {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { CredentialAnswer::Cancel })
    }
}

#[tokio::test]
async fn a_port_of_another_account_is_refused_before_anything_is_sent() {
    let docker = |args: &[&str]| Command::new("docker").args(args).stdin(Stdio::null()).output();
    if docker(&["info", "--format", "{{.ServerVersion}}"]).map(|o| !o.status.success()).unwrap_or(true) {
        println!("SKIP: docker is not available");
        return;
    }
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/vnc");
    let out = docker(&["build", "-q", "-t", IMAGE, dir]).unwrap();
    assert!(out.status.success(), "docker build: {}", String::from_utf8_lossy(&out.stderr));
    let name = format!("partnerit-vnc-foreign-{}", std::process::id());
    let mut child = Command::new("docker")
        .args(["run", "--rm", "--name", &name, "--network", "host", "--user", "12345:12345", "--entrypoint", "perl", IMAGE, "-e", LISTENER])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let _container = Container(name, child);
    let port: u16 = lines.next().expect("the listener did not start").unwrap().trim().parse().unwrap();

    let asked = Asked(AtomicUsize::new(0));
    let e = connect(&Target::new("127.0.0.1", port).unwrap(), &ConnectOptions::default(), &asked).await.unwrap_err();
    assert!(matches!(&e, ConnectError::ForeignListener { account } if account.contains("user id 12345")), "{e}");
    assert_eq!(asked.0.load(Ordering::SeqCst), 0);
    assert_eq!(lines.next().unwrap().unwrap(), "received 0");
}
