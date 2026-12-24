//! The pipe's framing: one JSON message per NUL-terminated record, both ways (`--remote-debugging-pipe`).

/// The largest message accepted from the browser. A full-page PNG screenshot in base64 is the largest thing the
/// library asks for; a message above this ends the connection instead of growing memory without bound.
pub const MAX_MESSAGE: usize = 256 * 1024 * 1024;

/// Splits the byte stream from the browser into messages.
pub struct Framer {
    buf: Vec<u8>,
    limit: usize,
    /// Bytes of `buf` already searched for a NUL (so a long message is not searched again on every read).
    scanned: usize,
}

/// A record above [`MAX_MESSAGE`].
#[derive(Debug, PartialEq, Eq)]
pub struct TooLarge(pub usize);

impl Default for Framer {
    fn default() -> Framer {
        Framer::with_limit(MAX_MESSAGE)
    }
}

impl Framer {
    pub fn with_limit(limit: usize) -> Framer {
        Framer { buf: Vec::new(), limit, scanned: 0 }
    }

    /// Adds bytes read from the pipe and returns the complete records (without their NUL).
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, TooLarge> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut start = 0;
        let mut i = self.scanned;
        while let Some(off) = self.buf[i..].iter().position(|b| *b == 0) {
            let end = i + off;
            out.push(self.buf[start..end].to_vec());
            start = end + 1;
            i = start;
        }
        self.buf.drain(..start);
        self.scanned = self.buf.len();
        if self.buf.len() > self.limit {
            return Err(TooLarge(self.buf.len()));
        }
        Ok(out)
    }

    /// Bytes of an incomplete record held.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }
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
        assert_eq!(f.push(b"{\"a\":1}\0{\"b\"").unwrap(), vec![b"{\"a\":1}".to_vec()]);
        assert_eq!(f.pending(), 4);
        assert_eq!(f.push(b":2}").unwrap(), Vec::<Vec<u8>>::new());
        assert_eq!(f.push(b"\0\0{}\0").unwrap(), vec![b"{\"b\":2}".to_vec(), b"".to_vec(), b"{}".to_vec()]);
        assert_eq!(f.pending(), 0);
    }

    #[test]
    fn one_byte_at_a_time() {
        let mut f = Framer::default();
        let mut got = Vec::new();
        for b in b"{\"x\":\"\xc5\xbc\"}\0[1]\0" {
            got.extend(f.push(&[*b]).unwrap());
        }
        assert_eq!(got, vec![b"{\"x\":\"\xc5\xbc\"}".to_vec(), b"[1]".to_vec()]);
    }

    #[test]
    fn encode_appends_nul() {
        let e = encode(&serde_json::json!({"id": 1, "method": "Browser.close"}));
        assert_eq!(*e.last().unwrap(), 0);
        assert_eq!(e.iter().filter(|b| **b == 0).count(), 1);
    }

    #[test]
    fn refuses_a_record_without_end_above_the_limit() {
        let mut f = Framer::with_limit(1000);
        assert!(f.push(&[b'a'; 600]).is_ok());
        assert_eq!(f.push(&[b'a'; 600]), Err(TooLarge(1200)));
        // A complete record under the limit is fine even when many arrive at once.
        let mut f = Framer::with_limit(1000);
        let mut many = Vec::new();
        for _ in 0..10 {
            many.extend_from_slice(&[b'b'; 500]);
            many.push(0);
        }
        assert_eq!(f.push(&many).unwrap().len(), 10);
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
