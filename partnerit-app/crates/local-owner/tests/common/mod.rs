//! Another account of this computer that listens on a port a test names: a container's, which shares this computer's
//! network, so its listener is one of this computer's sockets with the user id 12345 (named
//! `partnerit-foreign-<test>-<pid>`, on 127.0.0.1 only, removed when the test ends; the image is the one of
//! `crates/vnc/tests/tigervnc.rs`). Used by the tests of the crates that connect to a tunnel's local port.

use std::io::{BufRead as _, BufReader, Lines, Write as _};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

const IMAGE: &str = "partnerit-vnc-tigervnc:test";
/// Reads a port, listens on it as soon as it is free, then prints for each connection what it received.
const LISTENER: &str = r#"
use IO::Socket::INET; $| = 1; print "started\n";
my $p = <STDIN>; chomp $p; my $l;
for (1..200) { $l = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $p, Listen => 5) and last; select undef, undef, undef, 0.05; }
$l or die "no port"; print "listening\n";
while (my $c = $l->accept) { my $b = ''; my $n = sysread($c, $b, 100); print "received ", ($n // 0), "\n"; }
"#;

pub struct Foreign {
    name: String,
    child: Child,
    stdin: ChildStdin,
    lines: Lines<BufReader<ChildStdout>>,
}

impl Foreign {
    /// `None`, after a line that says SKIP, without docker.
    pub fn start(test: &str) -> Option<Foreign> {
        let docker = |args: &[&str]| Command::new("docker").args(args).stdin(Stdio::null()).output();
        if docker(&["info", "--format", "{{.ServerVersion}}"]).map(|o| !o.status.success()).unwrap_or(true) {
            println!("SKIP: docker is not available");
            return None;
        }
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/vnc");
        let out = docker(&["build", "-q", "-t", IMAGE, dir]).unwrap();
        assert!(out.status.success(), "docker build: {}", String::from_utf8_lossy(&out.stderr));
        let name = format!("partnerit-foreign-{test}-{}", std::process::id());
        let mut child = Command::new("docker")
            .args(["run", "--rm", "-i", "--name", &name, "--network", "host", "--user", "12345:12345", "--entrypoint", "perl", IMAGE, "-e", LISTENER])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        let mut f = Foreign { name, child, stdin, lines: BufReader::new(stdout).lines() };
        assert_eq!(f.line(), "started");
        Some(f)
    }

    fn line(&mut self) -> String {
        self.lines.next().expect("the listener ended").unwrap()
    }

    /// Takes `port` (waits for it to be free, at most 10 seconds).
    pub fn listen(&mut self, port: u16) {
        writeln!(self.stdin, "{port}").unwrap();
        assert_eq!(self.line(), "listening");
    }

    /// `received <bytes>` of the next connection, once it has sent something or ended.
    #[allow(dead_code)]
    pub fn received(&mut self) -> String {
        self.line()
    }
}

impl Drop for Foreign {
    fn drop(&mut self) {
        // Created by this test, removed by it.
        let _ = Command::new("docker").args(["rm", "-f", &self.name]).output();
        let _ = self.child.wait();
    }
}
