//! The server name of a TLS ClientHello, read without consuming a byte of the connection.
//!
//! The front never terminates TLS: it peeks (`MSG_PEEK`) at the first records of the connection until the whole
//! ClientHello is there, takes the `server_name` extension (RFC 6066) and leaves every byte in the socket's receive
//! buffer for the account's core, which reads the same ClientHello as if it had accepted the connection itself. The same
//! look finds the early proof of a window key (`partnerit_link::early`) among the application protocols (RFC 7301).
//!
//! A ClientHello normally fits one TLS record (rustls, browsers). One split across consecutive handshake records is
//! accepted up to [`MAX_RECORDS`] records, so that a hello cut into tiny records cannot make the front peek at an
//! unbounded buffer. Anything that is not a ClientHello is malformed and the connection is closed.

use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::Instant;

/// The largest ClientHello the front reads (its handshake message, header included). A hello with a post-quantum key
/// share is about 1.8 KiB; 16 KiB leaves room for many extensions.
pub const MAX_HELLO: usize = 16 * 1024;
/// How many TLS records a ClientHello may be split into.
pub const MAX_RECORDS: usize = 4;
/// The most bytes the front ever peeks at.
pub const MAX_PEEK: usize = MAX_HELLO + MAX_RECORDS * RECORD_HEADER;

const RECORD_HEADER: usize = 5;
const CONTENT_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const EXTENSION_SERVER_NAME: u16 = 0;
const EXTENSION_ALPN: u16 = 16;
const NAME_TYPE_HOST: u8 = 0;
/// The largest TLS plaintext record (RFC 8446, section 5.1).
const MAX_RECORD: usize = 16 * 1024;

/// What the front and the core read of a ClientHello.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hello {
    /// Its server name (lower case), if it has one.
    pub name: Option<String>,
    /// The entry that looks like an early proof, unchecked.
    pub proof: Option<Vec<u8>>,
}

/// What the bytes peeked so far say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// A whole ClientHello.
    Hello(Hello),
    /// Not enough bytes yet.
    Partial,
    /// Not a ClientHello, or one the front does not read.
    Malformed(&'static str),
}

/// Parses the first bytes of a connection.
pub fn parse(buf: &[u8]) -> Parsed {
    let mut handshake = Vec::new();
    let mut at = 0;
    for _ in 0..MAX_RECORDS {
        let Some(header) = buf.get(at..at + RECORD_HEADER) else { return Parsed::Partial };
        if header[0] != CONTENT_HANDSHAKE {
            return Parsed::Malformed("not a TLS handshake record");
        }
        if header[1] != 3 {
            return Parsed::Malformed("not a TLS record version");
        }
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len == 0 || len > MAX_RECORD {
            return Parsed::Malformed("a TLS record of a length TLS does not allow");
        }
        let Some(fragment) = buf.get(at + RECORD_HEADER..at + RECORD_HEADER + len) else { return Parsed::Partial };
        handshake.extend_from_slice(fragment);
        at += RECORD_HEADER + len;
        if handshake.len() >= 4 {
            if handshake[0] != HANDSHAKE_CLIENT_HELLO {
                return Parsed::Malformed("the first handshake message is not a ClientHello");
            }
            let body = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
            if 4 + body > MAX_HELLO {
                return Parsed::Malformed("the ClientHello is too long");
            }
            if handshake.len() >= 4 + body {
                return match read(&handshake[4..4 + body]) {
                    Ok(hello) => Parsed::Hello(hello),
                    Err(why) => Parsed::Malformed(why),
                };
            }
        }
    }
    Parsed::Malformed("the ClientHello is split into too many records")
}

/// A cursor over the ClientHello's body.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        if self.0.len() < n {
            return Err("the ClientHello is cut short");
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, &'static str> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> Result<&'a [u8], &'static str> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Result<&'a [u8], &'static str> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

/// The server name and the early proof of a ClientHello's body (RFC 8446, section 4.1.2).
fn read(body: &[u8]) -> Result<Hello, &'static str> {
    let mut r = Reader(body);
    r.take(2)?; // legacy_version
    r.take(32)?; // random
    if r.vec8()?.len() > 32 {
        return Err("the ClientHello's session id is too long");
    }
    let suites = r.vec16()?;
    if suites.is_empty() || suites.len() % 2 != 0 {
        return Err("the ClientHello's cipher suites are malformed");
    }
    if r.vec8()?.is_empty() {
        return Err("the ClientHello has no compression method");
    }
    let mut hello = Hello::default();
    if r.0.is_empty() {
        return Ok(hello);
    }
    let mut extensions = Reader(r.vec16()?);
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.vec16()?;
        match kind {
            // The first one counts; TLS allows no second (the core's TLS ends the connection).
            EXTENSION_SERVER_NAME if hello.name.is_none() => hello.name = server_name(data)?,
            EXTENSION_ALPN if hello.proof.is_none() => hello.proof = early_proof(data)?,
            _ => {}
        }
    }
    Ok(hello)
}

/// The host name of a `server_name` extension.
fn server_name(data: &[u8]) -> Result<Option<String>, &'static str> {
    let mut list = Reader(Reader(data).vec16()?);
    while !list.0.is_empty() {
        let name_type = list.u8()?;
        let name = list.vec16()?;
        if name_type == NAME_TYPE_HOST {
            if name.is_empty() || !name.is_ascii() {
                return Err("the server name is not an ASCII host name");
            }
            return Ok(Some(String::from_utf8_lossy(name).to_ascii_lowercase()));
        }
    }
    Ok(None)
}

/// The first entry of a list of application protocols that looks like an early proof.
fn early_proof(data: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
    let mut list = Reader(Reader(data).vec16()?);
    while !list.0.is_empty() {
        let entry = list.vec8()?;
        if partnerit_link::early::is_proof(entry) {
            return Ok(Some(entry.to_vec()));
        }
    }
    Ok(None)
}

/// Why no server name was read from a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoHello {
    /// The hello did not arrive whole before the deadline.
    Slow,
    /// The client closed the connection first.
    Closed,
    Malformed(&'static str),
    Io(String),
}

/// Waits until the whole ClientHello is in the socket's receive buffer, at most until `deadline`, and returns what it
/// says and how many bytes were in the receive buffer (the hello and whatever followed it). Nothing is consumed.
///
/// Unread data keeps a socket readable, so peeking again at once would return the same bytes in a busy loop: while
/// the hello is incomplete the front waits a little longer between peeks (5 ms, doubling up to 100 ms).
pub async fn peek(stream: &TcpStream, deadline: Instant) -> Result<(Hello, usize), NoHello> {
    let mut buf = vec![0u8; MAX_PEEK];
    let mut seen = 0;
    let mut pause = Duration::from_millis(5);
    loop {
        let n = match tokio::time::timeout_at(deadline, stream.peek(&mut buf)).await {
            Err(_) => return Err(NoHello::Slow),
            Ok(Err(e)) => return Err(NoHello::Io(e.to_string())),
            Ok(Ok(0)) => return Err(NoHello::Closed),
            Ok(Ok(n)) => n,
        };
        match parse(&buf[..n]) {
            Parsed::Hello(hello) => return Ok((hello, n)),
            Parsed::Malformed(why) => return Err(NoHello::Malformed(why)),
            Parsed::Partial if n >= MAX_PEEK => return Err(NoHello::Malformed("the ClientHello is too long")),
            Parsed::Partial => {
                if n == seen {
                    if Instant::now() + pause >= deadline {
                        tokio::time::sleep_until(deadline).await;
                        return Err(NoHello::Slow);
                    }
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(Duration::from_millis(100));
                } else {
                    seen = n;
                    pause = Duration::from_millis(5);
                }
            }
        }
    }
}

/// What the ClientHello at the start of `stream` says, when it is there whole already, as it is on a connection the
/// front hands over. Nothing is consumed and nothing is waited for; the stream is non-blocking.
pub fn peek_now(stream: &std::net::TcpStream) -> Option<Hello> {
    let mut buf = vec![0u8; MAX_PEEK];
    let n = stream.peek(&mut buf).ok()?;
    match parse(&buf[..n]) {
        Parsed::Hello(hello) => Some(hello),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A ClientHello body with the given extensions (each `(type, data)`).
    fn body(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend([7u8; 32]);
        b.push(0); // session id
        b.extend([0, 2, 0x13, 0x01]); // one cipher suite
        b.extend([1, 0]); // null compression
        let mut ext = Vec::new();
        for (kind, data) in extensions {
            ext.extend(kind.to_be_bytes());
            ext.extend((data.len() as u16).to_be_bytes());
            ext.extend(data);
        }
        b.extend((ext.len() as u16).to_be_bytes());
        b.extend(ext);
        b
    }

    fn sni(name: &str) -> (u16, Vec<u8>) {
        let mut entry = vec![NAME_TYPE_HOST];
        entry.extend((name.len() as u16).to_be_bytes());
        entry.extend(name.as_bytes());
        let mut data = (entry.len() as u16).to_be_bytes().to_vec();
        data.extend(entry);
        (EXTENSION_SERVER_NAME, data)
    }

    fn named(name: &str) -> Parsed {
        Parsed::Hello(Hello { name: Some(name.into()), proof: None })
    }

    /// A ClientHello for `name`, in records of at most `record` bytes of handshake data.
    pub(crate) fn client_hello(name: Option<&str>, record: usize) -> Vec<u8> {
        let mut extensions = vec![(10u16, vec![0, 2, 0, 29]), (43, vec![2, 3, 4])];
        if let Some(n) = name {
            extensions.insert(1, sni(n));
        }
        let b = body(&extensions);
        let mut hs = vec![HANDSHAKE_CLIENT_HELLO];
        hs.extend(&(b.len() as u32).to_be_bytes()[1..]);
        hs.extend(b);
        let mut out = Vec::new();
        for chunk in hs.chunks(record) {
            out.extend([CONTENT_HANDSHAKE, 3, 1]);
            out.extend((chunk.len() as u16).to_be_bytes());
            out.extend(chunk);
        }
        out
    }

    #[test]
    fn the_server_name_is_read_from_a_whole_hello() {
        let hello = client_hello(Some("Operator.Jump.Example"), MAX_RECORD);
        assert_eq!(parse(&hello), named("operator.jump.example"));
        let mut more = hello.clone();
        more.extend([23, 3, 3, 0, 1, 0]);
        assert_eq!(parse(&more), named("operator.jump.example"));
    }

    #[test]
    fn an_early_proof_is_found_among_the_application_protocols() {
        let alpn = |entries: &[&[u8]]| {
            let list: Vec<u8> = entries.iter().flat_map(|e| std::iter::once(e.len() as u8).chain(e.iter().copied())).collect();
            let mut data = (list.len() as u16).to_be_bytes().to_vec();
            data.extend(list);
            (EXTENSION_ALPN, data)
        };
        let proof = &b"partnerit-early/1/AAAA"[..];
        for order in [vec![alpn(&[b"h2", proof]), sni("a.b")], vec![sni("a.b"), alpn(&[proof, b"http/1.1"])]] {
            assert_eq!(read(&body(&order)), Ok(Hello { name: Some("a.b".into()), proof: Some(proof.to_vec()) }));
        }
        assert_eq!(read(&body(&[sni("a.b"), alpn(&[b"h2"])])), Ok(Hello { name: Some("a.b".into()), proof: None }));
        assert!(read(&body(&[sni("a.b"), (EXTENSION_ALPN, vec![0, 5, 9, 1])])).is_err());
    }

    #[test]
    fn every_prefix_of_a_hello_is_partial() {
        let hello = client_hello(Some("operator.jump.example"), MAX_RECORD);
        for n in 0..hello.len() {
            assert_eq!(parse(&hello[..n]), Parsed::Partial, "{n}");
        }
    }

    #[test]
    fn a_hello_split_into_records_is_read_up_to_the_limit() {
        let len = client_hello(None, MAX_RECORD).len() - RECORD_HEADER;
        let split = client_hello(Some("operator.jump.example"), len.div_ceil(MAX_RECORDS) + 8);
        assert_eq!(parse(&split), named("operator.jump.example"));
        let header_split = client_hello(Some("operator.jump.example"), 2);
        assert!(matches!(parse(&header_split), Parsed::Malformed(_)), "a hello in 2-byte records needs more records than allowed");
        let tiny = client_hello(Some("operator.jump.example"), 16);
        assert!(matches!(parse(&tiny), Parsed::Malformed(_)));
    }

    #[test]
    fn a_hello_without_a_server_name_has_none() {
        assert_eq!(parse(&client_hello(None, MAX_RECORD)), Parsed::Hello(Hello::default()));
    }

    #[test]
    fn what_is_not_a_client_hello_is_malformed() {
        assert!(matches!(parse(b"GET / HTTP/1.1\r\n\r\n"), Parsed::Malformed(_)));
        assert!(matches!(parse(b"SSH-2.0-OpenSSH_9.6\r\n"), Parsed::Malformed(_)));
        let mut server_hello = client_hello(Some("a.b"), MAX_RECORD);
        server_hello[5] = 2;
        assert!(matches!(parse(&server_hello), Parsed::Malformed(_)));
        assert!(matches!(parse(&[22, 3, 1, 0, 0]), Parsed::Malformed(_)));
        assert!(matches!(parse(&[22, 3, 1, 0x40, 1]), Parsed::Malformed(_)));
        // A handshake that announces more than the front reads.
        assert!(matches!(parse(&[22, 3, 1, 0, 4, 1, 0x01, 0, 0]), Parsed::Malformed(_)));
        // A body cut short inside its own length.
        let mut cut = vec![22, 3, 1, 0, 8, 1, 0, 0, 4];
        cut.extend([3, 3, 0, 0]);
        assert!(matches!(parse(&cut), Parsed::Malformed(_)));
    }
}
