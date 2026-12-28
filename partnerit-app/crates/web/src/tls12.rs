//! The second reading of a server's certificate (job-6e5j), for servers rustls shares no cipher suite with: an old
//! administration panel may offer TLS 1.2 with CBC suites or the RSA key exchange only. Chromium still speaks those, so
//! the page would open, but the question to the person needs the certificate first.
//!
//! No connection is made here: one ClientHello is sent, and the server's answer is read up to its Certificate message,
//! which TLS 1.2 sends in the clear. No key is agreed, nothing is verified and nothing else is sent. The answer is
//! untrusted input: every length is checked against what is there, and what is read in all is limited.

use crate::tls::Connection;
use std::io::{Read, Write};
use std::net::IpAddr;

/// The TLS 1.2 suites Chromium 159 offers, in its order: with the ones rustls has too, so that the server chooses as it does for
/// the browser.
const SUITES: [u16; 12] = [
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, // ECDHE with AES-GCM and ChaCha20
    0xc013, 0xc014, // ECDHE_RSA with AES-CBC
    0x009c, 0x009d, 0x002f, 0x0035, // RSA key exchange with AES-GCM and AES-CBC
];
const GROUPS: [u16; 3] = [0x001d, 0x0017, 0x0018]; // X25519, P-256, P-384
const SIGNATURES: [u16; 8] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];

/// All that is read of one answer, headers included. A chain of a few certificates is under 10 KiB.
const MAX_READ: usize = 128 * 1024;
/// The longest record that is not encrypted (RFC 5246, 6.2.1).
const MAX_RECORD: usize = 1 << 14;
/// Warnings before the answer that are passed over, as Chromium does: old servers send `unrecognized_name` as one.
const MAX_WARNINGS: usize = 4;

const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const SERVER_HELLO: u8 = 2;
const CERTIFICATE: u8 = 11;
const TLS12: u16 = 0x0303;

/// Asks the server for its certificate and gives the DER of the first one it sends. The stream ends the time.
pub(crate) fn read_certificate(stream: &mut (impl Read + Write), host: &str, of: Connection, random: &[u8; 32]) -> Result<Vec<u8>, String> {
    stream.write_all(&client_hello(host, of, random)).and_then(|()| stream.flush()).map_err(|e| e.to_string())?;
    certificate_of(stream)
}

/// A vector with a 16-bit length in front.
fn sized(body: &[u8]) -> Vec<u8> {
    // Only for the short, fixed contents of the hello; the host name is checked by the caller.
    let mut v = u16::try_from(body.len()).unwrap_or_default().to_be_bytes().to_vec();
    v.extend_from_slice(body);
    v
}

fn numbers(list: &[u16]) -> Vec<u8> {
    sized(&list.iter().flat_map(|n| n.to_be_bytes()).collect::<Vec<_>>())
}

fn client_hello(host: &str, of: Connection, random: &[u8; 32]) -> Vec<u8> {
    let mut extensions = Vec::new();
    let mut extension = |kind: u16, body: &[u8]| {
        extensions.extend_from_slice(&kind.to_be_bytes());
        extensions.extend_from_slice(&sized(body));
    };
    // The server name, as the browser sends it: without a final dot, and never an IP address (RFC 6066).
    let name = host.trim_end_matches('.');
    if name.parse::<IpAddr>().is_err() && (1..=253).contains(&name.len()) {
        extension(0, &sized(&[&[0], sized(name.as_bytes()).as_slice()].concat()));
    }
    extension(23, &[]); // extended_master_secret
    extension(0xff01, &[0]); // renegotiation_info
    extension(10, &numbers(&GROUPS));
    extension(11, &[1, 0]); // ec_point_formats: uncompressed
    let protocols: Vec<u8> = of.protocols().iter().flat_map(|p| [&[p.len() as u8], *p].concat()).collect();
    extension(16, &sized(&protocols)); // ALPN, as the first reading
    extension(13, &numbers(&SIGNATURES));

    let mut body = TLS12.to_be_bytes().to_vec();
    body.extend_from_slice(random);
    body.push(0); // no session
    body.extend_from_slice(&numbers(&SUITES));
    body.extend_from_slice(&[1, 0]); // no compression
    body.extend_from_slice(&sized(&extensions));

    let mut message = vec![1, 0];
    message.extend_from_slice(&sized(&body));
    // The record's version is 3.1 in a first hello (RFC 5246, E.1).
    let mut record = vec![HANDSHAKE, 3, 1];
    record.extend_from_slice(&sized(&message));
    record
}

/// Bytes of a message, taken from the front; an error when there are fewer.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let (a, b) = self.0.split_at_checked(n).ok_or("a length in the server's answer is wrong")?;
        self.0 = b;
        Ok(a)
    }
    /// A big-endian number of `n` (at most 3) bytes.
    fn number(&mut self, n: usize) -> Result<usize, String> {
        Ok(self.take(n)?.iter().fold(0, |a, b| a << 8 | usize::from(*b)))
    }
}

/// The server's handshake messages: they may span records, and several may share one.
struct Messages<'a, R> {
    stream: &'a mut R,
    /// Read and not taken yet.
    waiting: Vec<u8>,
    read: usize,
    warnings: usize,
}

impl<R: Read> Messages<'_, R> {
    /// The contents of the next handshake record are added to what waits.
    fn record(&mut self) -> Result<(), String> {
        let mut head = [0u8; 5];
        self.stream.read_exact(&mut head).map_err(|e| e.to_string())?;
        let [kind, major, _, a, b] = head;
        let len = usize::from(u16::from_be_bytes([a, b]));
        if major != 3 || !matches!(kind, ALERT | HANDSHAKE) {
            return Err("the server did not answer in TLS".into());
        }
        if len == 0 || len > MAX_RECORD {
            return Err("a record of the server has a wrong length".into());
        }
        self.read += head.len() + len;
        if self.read > MAX_READ {
            return Err("the server's answer is too long".into());
        }
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body).map_err(|e| e.to_string())?;
        if kind == HANDSHAKE {
            self.waiting.extend_from_slice(&body);
            return Ok(());
        }
        let &[level, what] = body.as_slice() else { return Err("an alert of the server has a wrong length".into()) };
        self.warnings += 1;
        if level != 1 || what == 0 || self.warnings > MAX_WARNINGS {
            return Err(format!("the server refused the connection (TLS alert {what})"));
        }
        Ok(())
    }

    fn next(&mut self, kind: u8) -> Result<Vec<u8>, String> {
        while self.waiting.len() < 4 {
            self.record()?;
        }
        let mut head = Bytes(&self.waiting);
        let (got, len) = (head.number(1)?, head.number(3)?);
        if got != usize::from(kind) {
            return Err(format!("the server sent the handshake message {got} where {kind} was expected"));
        }
        if len > MAX_READ {
            return Err("the server's answer is too long".into());
        }
        while self.waiting.len() < 4 + len {
            self.record()?;
        }
        let rest = self.waiting.split_off(4 + len);
        Ok(std::mem::replace(&mut self.waiting, rest).split_off(4))
    }
}

/// The first certificate of the server's answer.
fn certificate_of(stream: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut messages = Messages { stream, waiting: Vec::new(), read: 0, warnings: 0 };
    let hello = messages.next(SERVER_HELLO)?;
    let mut hello = Bytes(&hello);
    let version = hello.number(2)?;
    hello.take(32)?;
    let session = hello.number(1)?;
    hello.take(session)?;
    let suite = hello.number(2)?;
    // An older version is refused by the browser too. An answer of TLS 1.3 says 1.2 here and has a suite that was not offered;
    // its certificate would be encrypted.
    if version != usize::from(TLS12) || !SUITES.iter().any(|s| usize::from(*s) == suite) {
        return Err(format!("the server chose what was not offered (version {version:04x}, suite {suite:04x})"));
    }
    let message = messages.next(CERTIFICATE)?;
    let mut message = Bytes(&message);
    let len = message.number(3)?;
    let mut list = Bytes(message.take(len)?);
    if !message.0.is_empty() {
        return Err("a length in the server's answer is wrong".into());
    }
    let len = list.number(3)?;
    let first = list.take(len)?;
    if first.is_empty() {
        return Err("the server sent no certificate".into());
    }
    Ok(first.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Not a certificate: the reader does not look into it.
    const FAKE: &[u8] = b"FAKE certificate";

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        [&[kind], &(body.len() as u32).to_be_bytes()[1..], body].concat()
    }
    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        [&[kind, 3, 3], &(body.len() as u16).to_be_bytes()[..], body].concat()
    }
    fn hello(version: u16, suite: u16) -> Vec<u8> {
        message(SERVER_HELLO, &[&version.to_be_bytes()[..], &[7; 32], &[2, 9, 9], &suite.to_be_bytes(), &[0, 0, 0]].concat())
    }
    fn chain(certs: &[&[u8]]) -> Vec<u8> {
        let list: Vec<u8> = certs.iter().flat_map(|c| [&(c.len() as u32).to_be_bytes()[1..], c].concat()).collect();
        message(CERTIFICATE, &[&(list.len() as u32).to_be_bytes()[1..], &list].concat())
    }
    fn read(bytes: &[u8]) -> Result<Vec<u8>, String> {
        certificate_of(&mut &bytes[..])
    }

    #[test]
    fn messages_in_one_record_in_two_and_split_at_every_byte() {
        let all = [hello(TLS12, 0x002f), chain(&[FAKE, b"FAKE issuer"])].concat();
        assert_eq!(read(&record(HANDSHAKE, &all)).unwrap(), FAKE);
        for at in 1..all.len() {
            assert_eq!(read(&[record(HANDSHAKE, &all[..at]), record(HANDSHAKE, &all[at..])].concat()).unwrap(), FAKE, "split at {at}");
        }
        assert_eq!(read(&all.iter().flat_map(|b| record(HANDSHAKE, &[*b])).collect::<Vec<_>>()).unwrap(), FAKE);
        // What follows the certificate in its record is left.
        assert_eq!(read(&record(HANDSHAKE, &[all, message(14, &[])].concat())).unwrap(), FAKE);
    }

    #[test]
    fn a_truncated_answer_is_an_error_at_every_length() {
        let all = record(HANDSHAKE, &[hello(TLS12, 0xc013), chain(&[FAKE])].concat());
        for n in 0..all.len() {
            assert!(read(&all[..n]).is_err(), "{n} bytes");
        }
        assert!(read(&all).is_ok());
    }

    /// Every byte of the answer changed to several values: no panic, and never more than was sent.
    #[test]
    fn wrong_lengths_are_errors() {
        let good = record(HANDSHAKE, &[hello(TLS12, 0xc013), chain(&[FAKE])].concat());
        for i in 0..good.len() {
            for v in [0, 1, 0x7f, 0x80, 0xff] {
                let mut bad = good.clone();
                bad[i] = v;
                if let Ok(c) = read(&bad) {
                    assert!(c.len() <= FAKE.len(), "byte {i} as {v}");
                }
            }
        }
        let with = |body: &[u8]| read(&record(HANDSHAKE, &[hello(TLS12, 0xc013), message(CERTIFICATE, body)].concat()));
        assert!(with(&[]).is_err());
        assert!(with(&[0, 0, 0]).is_err(), "an empty list");
        assert!(with(&[0, 0, 3, 0, 0, 0]).is_err(), "an empty certificate");
        assert!(with(&[0, 0, 4, 0, 0, 2, 1]).is_err(), "a certificate longer than the list");
        assert!(with(&[0, 0, 9, 0, 0, 1, 1]).is_err(), "a list longer than the message");
        assert!(with(&[0, 0, 4, 0, 0, 1, 1, 5]).is_err(), "a message longer than the list");
        // A session id longer than the hello.
        assert!(read(&record(HANDSHAKE, &message(SERVER_HELLO, &[&[3, 3][..], &[7; 32], &[255, 0]].concat()))).is_err());
        assert!(read(&record(HANDSHAKE, &[])).is_err());
        assert!(read(&[&[HANDSHAKE, 3, 3, 0x40, 1][..], &[0; 0x4001]].concat()).unwrap_err().contains("wrong length"));
    }

    #[test]
    fn alerts_are_errors_and_a_warning_is_passed_over() {
        let good = record(HANDSHAKE, &[hello(TLS12, 0x009c), chain(&[FAKE])].concat());
        let after = |alert: &[u8]| read(&[record(ALERT, alert), good.clone()].concat());
        assert!(after(&[2, 40]).unwrap_err().contains("alert 40"));
        assert!(after(&[1, 0]).is_err(), "close_notify");
        assert!(after(&[2]).is_err());
        assert_eq!(after(&[1, 112]).unwrap(), FAKE);
        assert!(read(&[record(ALERT, &[1, 112]).repeat(5), good.clone()].concat()).is_err());
    }

    #[test]
    fn other_versions_and_other_protocols_are_errors() {
        let answer = |v, s| read(&record(HANDSHAKE, &[hello(v, s), chain(&[FAKE])].concat()));
        assert!(answer(TLS12, 0x1301).is_err(), "TLS 1.3");
        assert!(answer(0x0301, 0x002f).is_err(), "TLS 1.0");
        assert!(answer(TLS12, 0x0005).is_err(), "a suite that was not offered");
        assert!(read(b"HTTP/1.1 400 Bad Request\r\n\r\n").is_err());
        assert!(read(&record(HANDSHAKE, &chain(&[FAKE]))).is_err(), "no hello");
    }

    #[test]
    fn an_answer_without_end_is_left() {
        // Announced as long, and sent.
        let long = message(CERTIFICATE, &vec![0; 0x00ff_ffff]);
        assert!(read(&record(HANDSHAKE, &[&hello(TLS12, 0x002f), &long[..8000]].concat())).unwrap_err().contains("too long"));
        struct Endless(usize);
        impl Read for Endless {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                // Records of one byte; the message says it is 100 KiB long.
                let head = [message(SERVER_HELLO, &[0; 100 * 1024])[..4].to_vec(), vec![0; 1]].concat();
                buf.iter_mut().enumerate().for_each(|(i, b)| {
                    let at = self.0 + i;
                    *b = [HANDSHAKE, 3, 3, 0, 1, *head.get(at / 6).unwrap_or(&0)][at % 6];
                });
                self.0 += buf.len();
                Ok(buf.len())
            }
        }
        let mut endless = Endless(0);
        assert!(certificate_of(&mut endless).unwrap_err().contains("too long"));
        // The header that goes past the limit is read, its record is not.
        assert!(endless.0 <= MAX_READ + 5, "{}", endless.0);
    }

    /// The parts of the hello, read back: the name for a host, none for an address.
    #[test]
    fn the_hello_names_a_host_and_no_address() {
        let names = |host: &str| {
            let h = client_hello(host, Connection::Page, &[7; 32]);
            let mut r = Bytes(&h);
            assert_eq!(r.take(3).unwrap(), [HANDSHAKE, 3, 1]);
            assert_eq!(r.number(2).unwrap(), r.0.len());
            assert_eq!(r.number(1).unwrap(), 1);
            assert_eq!(r.number(3).unwrap(), r.0.len());
            r.take(2 + 32 + 1).unwrap();
            let suites = r.number(2).unwrap();
            assert_eq!(r.take(suites).unwrap().len(), 2 * SUITES.len());
            assert_eq!(r.take(2).unwrap(), [1, 0]);
            assert_eq!(r.number(2).unwrap(), r.0.len());
            let mut name = None;
            while !r.0.is_empty() {
                let kind = r.number(2).unwrap();
                let len = r.number(2).unwrap();
                let body = r.take(len).unwrap();
                if kind == 0 {
                    name = Some(String::from_utf8(body[5..].to_vec()).unwrap());
                }
            }
            name
        };
        assert_eq!(names("panel.example.test."), Some("panel.example.test".into()));
        assert_eq!(names("127.0.0.1"), None);
        assert_eq!(names("fd00::5"), None);
    }
}
