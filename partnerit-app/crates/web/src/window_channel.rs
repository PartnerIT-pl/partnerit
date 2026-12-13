//! The core's end of the DevTools protocol of a browser that runs on the operator's computer (the opt-in local-browser
//! mode, plan: "Where the browser of a web session runs"). The core stays the protocol client; the window relays its
//! messages to the browser's pipe. The link carries them on a byte stream the window opens (`relay.open {target:
//! "cdp"}`, `partnerit-link`'s `PROTOCOL.md` 5.3), one JSON message per NUL-terminated record, as on the pipe.
//!
//! The channel has three states:
//! - **attached**: a stream of the window carries the records both ways;
//! - **detached**: the window's link is gone. Calls are refused at once with [`crate::WebError::WindowDetached`],
//!   calls that were waiting fail the same way, and the session stays: the window keeps the browser, and a stream it
//!   opens again on a new link attaches the channel again ([`WindowChannel::attach`]);
//! - **ended**: the session is over ([`WindowChannel::end`]): the connection sees the end of its records and ends,
//!   as when a pipe closes.
//!
//! The program that owns the link (the core) moves the records: [`WindowChannel::attach`] gives it the records to
//! write to the window's stream, [`WindowChannel::deliver`] takes the records the stream brought, and
//! [`WindowChannel::detach`] says that the stream ended.

use std::io;
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, watch};

/// Records the connection's reader may have waiting before the stream's reader waits (backpressure, as on the pipe).
pub const INBOUND_QUEUE: usize = 1024;

/// What the connection's reader gets.
pub(crate) enum Inbound {
    /// One record (a JSON message without its NUL).
    Record(Vec<u8>),
    /// The window's stream ended: waiting calls fail with `WindowDetached`.
    Detached,
}

struct State {
    /// The generation of the attached stream and its outgoing records.
    out: Option<(u64, mpsc::UnboundedSender<Vec<u8>>)>,
    generation: u64,
    ended: bool,
}

/// One browser's channel through the window. Cloned as an `Arc`.
pub struct WindowChannel {
    st: Mutex<State>,
    inbound: Mutex<Option<mpsc::Sender<Inbound>>>,
    attached: watch::Sender<bool>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl WindowChannel {
    /// A detached channel and the receiver of its records, for [`crate::cdp::Connection::over_window`].
    pub fn new() -> (Arc<WindowChannel>, WindowRecords) {
        let (tx, rx) = mpsc::channel(INBOUND_QUEUE);
        let c = Arc::new(WindowChannel {
            st: Mutex::new(State { out: None, generation: 0, ended: false }),
            inbound: Mutex::new(Some(tx)),
            attached: watch::channel(false).0,
        });
        (c, WindowRecords(rx))
    }

    /// A stream of the window attaches: the records the connection writes from now on come out of the returned
    /// receiver, numbered by the returned generation. A stream attached before is replaced (its generation is no
    /// longer delivered). `None` once the channel has ended.
    pub fn attach(&self) -> Option<(u64, mpsc::UnboundedReceiver<Vec<u8>>)> {
        let mut st = lock(&self.st);
        if st.ended {
            return None;
        }
        st.generation += 1;
        let (tx, rx) = mpsc::unbounded_channel();
        st.out = Some((st.generation, tx));
        let g = st.generation;
        drop(st);
        self.attached.send_replace(true);
        Some((g, rx))
    }

    /// A record the stream of generation `generation` brought. False when that stream is no longer the attached one or
    /// the channel has ended (the caller then stops reading it).
    pub async fn deliver(&self, generation: u64, record: Vec<u8>) -> bool {
        if !lock(&self.st).out.as_ref().is_some_and(|(g, _)| *g == generation) {
            return false;
        }
        let tx = lock(&self.inbound).clone();
        match tx {
            Some(tx) => tx.send(Inbound::Record(record)).await.is_ok(),
            None => false,
        }
    }

    /// The stream of generation `generation` ended: the channel is detached unless a newer stream replaced it.
    pub fn detach(&self, generation: u64) {
        let mut st = lock(&self.st);
        if !st.out.as_ref().is_some_and(|(g, _)| *g == generation) {
            return;
        }
        st.out = None;
        drop(st);
        self.attached.send_replace(false);
        if let Some(tx) = lock(&self.inbound).clone() {
            let _ = tx.try_send(Inbound::Detached);
        }
    }

    /// Whether a stream of the window is attached.
    pub fn is_attached(&self) -> bool {
        lock(&self.st).out.is_some()
    }

    /// Follows the attached state.
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.attached.subscribe()
    }

    /// Whether the channel has ended.
    pub fn is_ended(&self) -> bool {
        lock(&self.st).ended
    }

    /// Ends the channel for good: the stream (if any) gets no more records and the connection ends.
    pub fn end(&self) {
        {
            let mut st = lock(&self.st);
            st.ended = true;
            st.out = None;
        }
        self.attached.send_replace(false);
        lock(&self.inbound).take();
    }

    /// Sends the window one request of the core's own (a JSON object the window recognises by its `partnerit` key).
    pub fn request(&self, message: &serde_json::Value) -> io::Result<()> {
        self.send(&crate::framing::encode(message))
    }

    /// Writes one record to the attached stream; `NotConnected` while detached.
    pub(crate) fn send(&self, record: &[u8]) -> io::Result<()> {
        let st = lock(&self.st);
        match &st.out {
            Some((_, tx)) if tx.send(record.to_vec()).is_ok() => Ok(()),
            _ if st.ended => Err(io::Error::new(io::ErrorKind::BrokenPipe, "the channel has ended")),
            _ => Err(io::Error::new(io::ErrorKind::NotConnected, "the window is not linked")),
        }
    }
}

/// The records of a channel, read by the connection's reading thread.
pub struct WindowRecords(pub(crate) mpsc::Receiver<Inbound>);

/// The connection's writer on a channel: one `write` is one whole record (with its NUL), as `Connection` writes them.
pub(crate) struct ChannelWriter(pub(crate) Arc<WindowChannel>);

impl io::Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.send(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn attach_detach_and_end() {
        let (c, mut records) = WindowChannel::new();
        assert!(c.send(b"x\0").map_err(|e| e.kind()) == Err(io::ErrorKind::NotConnected), "detached at first");
        let (g1, mut out1) = c.attach().unwrap();
        c.send(b"a\0").unwrap();
        assert_eq!(out1.recv().await.unwrap(), b"a\0");
        assert!(c.deliver(g1, b"r1".to_vec()).await);
        assert!(matches!(records.0.recv().await, Some(Inbound::Record(r)) if r == b"r1"));
        // A newer stream replaces the old one: the old generation is no longer delivered, and its end detaches nothing.
        let (g2, _out2) = c.attach().unwrap();
        assert!(!c.deliver(g1, b"late".to_vec()).await);
        c.detach(g1);
        assert!(c.is_attached());
        c.detach(g2);
        assert!(!c.is_attached());
        assert!(matches!(records.0.recv().await, Some(Inbound::Detached)));
        c.end();
        assert!(c.attach().is_none());
        assert_eq!(c.send(b"x\0").map_err(|e| e.kind()), Err(io::ErrorKind::BrokenPipe));
        assert!(records.0.recv().await.is_none(), "the records end with the channel");
    }
}
