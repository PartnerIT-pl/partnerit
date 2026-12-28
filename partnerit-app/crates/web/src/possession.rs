//! Whether a handshake's signature proves that the server holds its certificate's key, where webpki does not say: it refuses
//! an X.509 v1 certificate before it looks at the signature, and calls the signature of a 1024-bit RSA key a wrong one.
//!
//! The certificate is untrusted input: every length is checked against what is there.

use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::alg_id;
use rustls::DigitallySignedStruct;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Proof {
    Held,
    Wrong,
    /// A key or an algorithm this application cannot check.
    Unknown,
}

/// What the signature says. In TLS 1.3 a scheme means its first algorithm only (as in rustls).
pub(crate) fn judge(message: &[u8], cert: &[u8], dss: &DigitallySignedStruct, supported: &WebPkiSupportedAlgorithms, tls13: bool) -> Proof {
    let Some((algorithm, key)) = public_key(cert) else { return Proof::Unknown };
    // The sizes the provider's RSA algorithms take; another size is a failure there, whatever the signature is.
    if algorithm == alg_id::RSA_ENCRYPTION.as_ref() && !rsa_bits(key).is_some_and(|n| (2048..=8192).contains(&n)) {
        return Proof::Unknown;
    }
    let algorithms = supported.mapping.iter().find(|(scheme, _)| *scheme == dss.scheme).map_or(&[][..], |(_, a)| *a);
    let mut fitting = algorithms.iter().take(if tls13 { 1 } else { usize::MAX }).filter(|a| a.public_key_alg_id().as_ref() == algorithm).peekable();
    if fitting.peek().is_none() {
        return Proof::Unknown;
    }
    if fitting.any(|a| a.verify_signature(key, message, dss.signature()).is_ok()) {
        Proof::Held
    } else {
        Proof::Wrong
    }
}

/// The contents of the DER value at the front, which must have this tag; `rest` goes past it.
fn value<'a>(rest: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (&[got, first], mut after) = rest.split_first_chunk()?;
    let mut len = usize::from(first);
    if first >= 0x80 {
        let (long, more) = after.split_at_checked(usize::from(first & 0x7f)).filter(|(l, _)| (1..=3).contains(&l.len()))?;
        len = long.iter().fold(0, |n, b| n << 8 | usize::from(*b));
        after = more;
    }
    let (contents, more) = after.split_at_checked(len)?;
    *rest = more;
    (got == tag).then_some(contents)
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
/// `[0]`, the version; a v1 certificate has none.
const VERSION: u8 = 0xa0;

/// The algorithm identifier's contents and the key of a certificate of any version (RFC 5280, 4.1).
fn public_key(mut cert: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut cert = value(&mut cert, SEQUENCE)?;
    let mut body = value(&mut cert, SEQUENCE)?;
    if body.first() == Some(&VERSION) {
        value(&mut body, VERSION)?;
    }
    // Serial number, signature algorithm, issuer, validity, subject.
    for tag in [INTEGER, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE] {
        value(&mut body, tag)?;
    }
    let mut info = value(&mut body, SEQUENCE)?;
    let algorithm = value(&mut info, SEQUENCE)?;
    match value(&mut info, BIT_STRING)?.split_first()? {
        (0, key) => Some((algorithm, key)),
        _ => None,
    }
}

/// The size of an RSA key's modulus.
fn rsa_bits(mut key: &[u8]) -> Option<usize> {
    let mut key = value(&mut key, SEQUENCE)?;
    let modulus = value(&mut key, INTEGER)?;
    let at = modulus.iter().position(|b| *b != 0)?;
    Some((modulus.len() - at) * 8 - modulus[at].leading_zeros() as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
        [&[tag, 0x82], &(contents.len() as u16).to_be_bytes()[..], contents].concat()
    }

    fn certificate(version: &[u8], modulus: &[u8]) -> Vec<u8> {
        let key = der(SEQUENCE, &[der(INTEGER, modulus), der(INTEGER, &[1, 0, 1])].concat());
        let info = der(SEQUENCE, &[der(SEQUENCE, alg_id::RSA_ENCRYPTION.as_ref()), der(BIT_STRING, &[&[0], &key[..]].concat())].concat());
        let empty = der(SEQUENCE, &[]);
        der(SEQUENCE, &der(SEQUENCE, &[version, &der(INTEGER, &[1]), &empty, &empty, &empty, &empty, &info].concat()))
    }

    #[test]
    fn the_key_of_every_version_is_found() {
        for version in [&[][..], &[VERSION, 3, INTEGER, 1, 2]] {
            let modulus = [&[0, 0x80][..], &[7; 127]].concat();
            let cert = certificate(version, &modulus);
            let (algorithm, key) = public_key(&cert).unwrap();
            assert_eq!((algorithm, rsa_bits(key)), (alg_id::RSA_ENCRYPTION.as_ref(), Some(1024)));
            for n in 0..cert.len() {
                assert_eq!(public_key(&cert[..n]), None, "{n} bytes");
            }
        }
        assert_eq!(rsa_bits(&der(SEQUENCE, &der(INTEGER, &[0, 0]))), None);
        assert_eq!(rsa_bits(&der(SEQUENCE, &der(INTEGER, &[]))), None);
    }

    #[test]
    fn changed_bytes_do_not_panic() {
        let good = certificate(&[VERSION, 3, INTEGER, 1, 2], &[0x80; 128]);
        for i in 0..good.len() {
            for v in [0, 1, 0x7f, 0x80, 0x84, 0xff] {
                let mut bad = good.clone();
                bad[i] = v;
                let _ = public_key(&bad).map(|(_, key)| rsa_bits(key));
            }
        }
    }
}
