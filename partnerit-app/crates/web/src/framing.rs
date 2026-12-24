//! The pipe's framing: one JSON message per NUL-terminated record, both ways (`--remote-debugging-pipe`).

/// The largest picture accepted from the browser: a full-page PNG screenshot in base64.
pub const MAX_PICTURE: usize = 256 * 1024 * 1024;
/// The largest other message. Read into values it takes several times its size in memory; the page tree of a table of
/// 3000 rows is about a tenth of it.
pub const MAX_MESSAGE: usize = 48 * 1024 * 1024;
/// How the answer to `Page.captureScreenshot` begins, after its id. No page decides about it: the other answers read have
/// other members first.
const PICTURE: &[u8] = b",\"result\":{\"data\":\"";

/// Splits the byte stream from the browser into messages. A message above its limit is dropped as it comes; when it answers
/// a call, an error answer takes its place, so the call fails and the session goes on.
pub struct Framer {
    buf: Vec<u8>,
    limit: usize,
    /// The rest of a message above the limit is on its way.
    dropping: bool,
}

impl Default for Framer {
    fn default() -> Framer {
        Framer::with_limit(MAX_MESSAGE)
    }
}

impl Framer {
    pub fn with_limit(limit: usize) -> Framer {
        Framer { buf: Vec::new(), limit, dropping: false }
    }

    /// Adds bytes read from the pipe and returns the complete records (without their NUL).
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for (i, part) in bytes.split(|b| *b == 0).enumerate() {
            if i > 0 {
                // A NUL: the message before it is complete.
                self.end(&mut out);
            }
            if !self.dropping {
                self.buf.extend_from_slice(part);
                if self.buf.len() > self.limit && self.buf.len() > self.limit_of_message() {
                    out.extend(too_large(&self.buf));
                    self.buf = Vec::new();
                    self.dropping = true;
                }
            }
        }
        out
    }

    fn end(&mut self, out: &mut Vec<Vec<u8>>) {
        if !std::mem::take(&mut self.dropping) {
            out.push(std::mem::take(&mut self.buf));
        }
    }

    fn limit_of_message(&self) -> usize {
        let after_id = answer_id(&self.buf).map(|id| 6 + id.to_string().len()).and_then(|n| self.buf.get(n..));
        if after_id.is_some_and(|r| r.starts_with(PICTURE)) { MAX_PICTURE.max(self.limit) } else { self.limit }
    }

    /// Bytes of an incomplete record held.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }
}

/// The answer that takes the place of one above the limit; `None` for an event.
fn too_large(record: &[u8]) -> Option<Vec<u8>> {
    tracing::warn!("the browser sent a message above the limit; it is dropped");
    let id = answer_id(record)?;
    Some(serde_json::json!({"id": id, "error": {"code": 0, "message": "the answer is too large"}}).to_string().into_bytes())
}

/// The deepest nesting read. Chromium answers a call with an error itself above 300 levels (measured with version 159).
const MAX_DEPTH: usize = 512;

/// A record as JSON. `None` when it is none or nests deeper than [`MAX_DEPTH`]: the depth is counted before it is read, so
/// reading it (and dropping it) takes a bounded part of the stack.
pub fn parse(raw: &[u8]) -> Option<serde_json::Value> {
    use serde::Deserialize;
    let (mut depth, mut string, mut escaped) = (0usize, false, false);
    for b in raw {
        match b {
            _ if escaped => escaped = false,
            b'\\' if string => escaped = true,
            b'"' => string = !string,
            _ if string => {}
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return None;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    let mut d = serde_json::Deserializer::from_slice(raw);
    d.disable_recursion_limit();
    let v = serde_json::Value::deserialize(&mut d).ok()?;
    d.end().ok()?;
    Some(v)
}

/// The id of a record that [`parse`] does not read: the browser writes the id of an answer first. The call that waits for
/// it then fails at once instead of at its timeout.
pub fn answer_id(raw: &[u8]) -> Option<u64> {
    let digits: Vec<u8> = raw.strip_prefix(b"{\"id\":")?.iter().copied().take_while(u8::is_ascii_digit).take(20).collect();
    std::str::from_utf8(&digits).ok()?.parse().ok()
}

/// One record to send: the JSON and its NUL.
pub fn encode(message: &serde_json::Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(message).expect("a JSON value serializes");
    bytes.push(0);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_records_across_reads() {
        let mut f = Framer::default();
        assert_eq!(f.push(b"{\"a\":1}\0{\"b\""), vec![b"{\"a\":1}".to_vec()]);
        assert_eq!(f.pending(), 4);
        assert_eq!(f.push(b":2}"), Vec::<Vec<u8>>::new());
        assert_eq!(f.push(b"\0\0{}\0"), vec![b"{\"b\":2}".to_vec(), b"".to_vec(), b"{}".to_vec()]);
        assert_eq!(f.pending(), 0);
    }

    #[test]
    fn one_byte_at_a_time() {
        let mut f = Framer::default();
        let mut got = Vec::new();
        for b in b"{\"x\":\"\xc5\xbc\"}\0[1]\0" {
            got.extend(f.push(&[*b]));
        }
        assert_eq!(got, vec![b"{\"x\":\"\xc5\xbc\"}".to_vec(), b"[1]".to_vec()]);
    }

    #[test]
    fn encode_appends_nul() {
        let e = encode(&serde_json::json!({"id": 1, "method": "Browser.close"}));
        assert_eq!(*e.last().unwrap(), 0);
        assert_eq!(e.iter().filter(|b| **b == 0).count(), 1);
    }

    /// The record is dropped as it comes, and the call it answers gets an error; what follows is read.
    #[test]
    fn a_record_above_the_limit_is_dropped_and_its_call_fails() {
        for chunk in [7, 100, 5000] {
            let mut f = Framer::with_limit(1000);
            let mut sent = b"{\"id\":31,\"result\":{\"nodes\":\"".to_vec();
            sent.extend_from_slice(&[b'a'; 3000]);
            sent.extend_from_slice(b"\"}}\0{\"method\":\"");
            sent.extend_from_slice(&[b'b'; 3000]);
            sent.extend_from_slice(b"\"}\0{\"id\":32}\0");
            let mut got = Vec::new();
            for c in sent.chunks(chunk) {
                got.extend(f.push(c));
                assert!(f.pending() <= 1000 + chunk);
            }
            assert_eq!(got.len(), 2, "the answer's error and the next record; the event is gone");
            let e = parse(&got[0]).unwrap();
            assert!(e["id"] == 31 && e["error"]["message"].is_string(), "{e}");
            assert_eq!(parse(&got[1]).unwrap()["id"], 32);
        }
    }

    #[test]
    fn a_picture_may_be_larger() {
        let mut f = Framer::with_limit(1000);
        let mut picture = b"{\"id\":5,\"result\":{\"data\":\"".to_vec();
        picture.extend_from_slice(&[b'A'; 5000]);
        picture.extend_from_slice(b"\"}}\0");
        assert_eq!(f.push(&picture).pop().map(|r| r.len()), Some(picture.len() - 1));
    }

    #[test]
    fn records_below_the_limit_pass() {
        // A complete record under the limit is fine even when many arrive at once.
        let mut f = Framer::with_limit(1000);
        let mut many = Vec::new();
        for _ in 0..10 {
            many.extend_from_slice(&[b'b'; 500]);
            many.push(0);
        }
        assert_eq!(f.push(&many).len(), 10);
    }

    #[test]
    fn deep_records_are_read_and_deeper_ones_name_their_call() {
        let deep = |n: usize| format!("{{\"id\":7,\"result\":{}\"[[[\\\"[\"{}}}", "[".repeat(n), "]".repeat(n)).into_bytes();
        assert_eq!(parse(&deep(300)).unwrap()["id"], 7);
        assert!(parse(&deep(100_000)).is_none());
        assert_eq!(answer_id(&deep(100_000)), Some(7));
        assert!(parse(b"{} x").is_none() && parse(b"nonsense").is_none());
        assert_eq!(answer_id(b"{\"method\":\"Page.x\"}"), None);
    }
}
