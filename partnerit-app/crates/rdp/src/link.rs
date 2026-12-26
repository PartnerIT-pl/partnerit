//! The link channel: a dynamic virtual channel named [`LINK_CHANNEL`] that carries a PartnerIT window's link to a core
//! in the RDP session (the RDP transport; spike 9.0f, `docs/spikes/rdp-link.md`).
//!
//! A process of the session (the core) opens the channel's server end with `WTSVirtualChannelOpenEx(WTS_CURRENT_SESSION,
//! "PartnerIT::Link", WTS_CHANNEL_OPTION_DYNAMIC)`; the server then sends this client a DVC Create Request for that name,
//! which the processor registered by [`crate::ConnectOptions::link_channel`] accepts. Every DVC message is delivered
//! whole: IronRDP reassembles the DataFirst/Data fragments (1590 bytes of payload each) before the processor sees them,
//! and `encode_dvc_messages` fragments an outgoing message the same way.
//!
//! [`crate::Session::link_stream`] gives the channel to the caller as a byte stream: the link's own framing
//! (`partnerit-link`) does not depend on message boundaries, so each write of the caller becomes one DVC message of at
//! most [`LINK_MESSAGE_MAX`] bytes. The channel is one ordered pipe: a large message delays every message behind it
//! (spike: a ping behind 32 MiB waited 30-288 ms), so the cap keeps the link's own interleaving of its streams intact.

use ironrdp_core::{impl_as_any, EncodeResult, WriteCursor};
use ironrdp_dvc::{DvcClientProcessor, DvcEncode, DvcMessage, DvcProcessor};
use ironrdp_pdu::PduResult;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

/// The name of the link's dynamic virtual channel; the core opens its server end under the same name.
pub const LINK_CHANNEL: &str = "PartnerIT::Link";
/// The largest DVC message the client sends on the link channel (spike: 16-64 KiB keeps the channel interleaved).
pub const LINK_MESSAGE_MAX: usize = 64 * 1024;

/// The most bytes of the channel's messages that wait for their reader. A message is taken from the connection as it
/// comes, while the reader of [`bridge`]'s stream takes them at its own speed (and nobody does before a stream is taken).
/// The link's own flow control keeps an honest core far below this: it has at most 256 KiB in flight on each of its
/// channels (`partnerit-link`, `flow::WINDOW`), so 128 MiB is 512 channels whose data all waits at once.
pub(crate) const LINK_WAITING_MAX: usize = 128 * 1024 * 1024;
/// What an event counts besides its bytes: its place in the queue and its allocation, so that empty and tiny messages are
/// bounded too.
const EVENT_COST: usize = 128;

/// What happened on the link channel.
#[derive(Debug)]
pub(crate) enum LinkEvent {
    /// The server created the channel (the process in the session opened it).
    Opened(#[expect(dead_code, reason = "held for its count")] Waiting),
    /// One whole DVC message.
    Data(Waiting),
    /// The server closed the channel (the process in the session closed it, or ended).
    Closed(#[expect(dead_code, reason = "held for its count")] Waiting),
}

/// An event on its way to the reader, counted until it is dropped.
#[derive(Debug)]
pub(crate) struct Waiting {
    bytes: Vec<u8>,
    waiting: Arc<AtomicUsize>,
}

impl Waiting {
    fn new(bytes: Vec<u8>, waiting: &Arc<AtomicUsize>) -> Waiting {
        waiting.fetch_add(bytes.len() + EVENT_COST, Ordering::SeqCst);
        Waiting { bytes, waiting: waiting.clone() }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.waiting.fetch_sub(self.bytes.len() + EVENT_COST, Ordering::SeqCst);
    }
}

pub(crate) struct LinkDvc {
    tx: mpsc::UnboundedSender<LinkEvent>,
    /// What waits in `tx`, of every opening of the channel on this connection.
    waiting: Arc<AtomicUsize>,
    /// The bound was passed: the link was ended, and nothing of this opening of the channel is delivered any more.
    ended: bool,
}

impl LinkDvc {
    /// `waiting`: one count for the connection, as `tx` is one queue for it.
    pub(crate) fn new(tx: mpsc::UnboundedSender<LinkEvent>, waiting: Arc<AtomicUsize>) -> LinkDvc {
        LinkDvc { tx, waiting, ended: false }
    }

    fn full(&self, more: usize) -> bool {
        self.waiting.load(Ordering::SeqCst) + more + EVENT_COST > LINK_WAITING_MAX
    }

    fn end(&mut self) {
        self.ended = true;
        let _ = self.tx.send(LinkEvent::Closed(Waiting::new(Vec::new(), &self.waiting)));
    }
}

impl_as_any!(LinkDvc);

impl DvcProcessor for LinkDvc {
    fn channel_name(&self) -> &str {
        LINK_CHANNEL
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        tracing::info!(target: "partnerit_rdp", "the link channel was opened by the server (id {channel_id})");
        // While the queue is full an opening is not even announced: nobody would get to it.
        self.ended = self.full(0);
        if !self.ended {
            let _ = self.tx.send(LinkEvent::Opened(Waiting::new(Vec::new(), &self.waiting)));
        }
        Ok(Vec::new())
    }

    fn process(&mut self, _channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        if self.ended {
            return Ok(Vec::new());
        }
        if self.full(payload.len()) {
            // Dropping a part of the stream would corrupt it, so the link ends, as when the channel closes.
            tracing::warn!(target: "partnerit_rdp", "the link channel sent more than {LINK_WAITING_MAX} bytes that were not read yet: the link ends");
            self.end();
            return Ok(Vec::new());
        }
        let _ = self.tx.send(LinkEvent::Data(Waiting::new(payload.to_vec(), &self.waiting)));
        Ok(Vec::new())
    }

    fn close(&mut self, channel_id: u32) {
        tracing::info!(target: "partnerit_rdp", "the link channel was closed by the server (id {channel_id})");
        if !self.ended {
            self.end();
        }
    }
}

impl DvcClientProcessor for LinkDvc {}

/// One outgoing message: the bytes as they are.
pub(crate) struct Raw(pub Vec<u8>);

impl ironrdp_core::Encode for Raw {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ironrdp_core::ensure_size!(in: dst, size: self.0.len());
        dst.write_slice(&self.0);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "PartnerIT link message"
    }

    fn size(&self) -> usize {
        self.0.len()
    }
}

impl DvcEncode for Raw {}

/// The link channel's events between two streams: the session keeps them while no stream is taken
/// ([`crate::Session::link_stream`]), and a bridge gives them back when its link ends. `opened`: the channel's next
/// open was already read (it ended the previous stream).
pub(crate) struct LinkEvents {
    pub rx: mpsc::UnboundedReceiver<LinkEvent>,
    pub opened: bool,
}

/// Where a bridge gives the events back.
pub(crate) type GiveBack = Box<dyn FnOnce(LinkEvents) + Send>;

/// Waits for the channel to be open now and returns the messages it brought since; `None` when the session ended. `opened`:
/// see [`LinkEvents`]. The events may tell of openings that ended before anybody asked: on a connection the core wizard
/// kept, those of the core that ran before the update. A stream of such an opening would only read its end (seen on the
/// win11 VM, job-jyjg), so everything that waits is read first and the last opening counts.
pub(crate) async fn next_open(events: &mut mpsc::UnboundedReceiver<LinkEvent>, opened: bool) -> Option<Vec<Waiting>> {
    let (mut open, mut messages) = (opened, Vec::new());
    loop {
        let event = if open {
            match events.try_recv() {
                Ok(e) => Some(e),
                Err(mpsc::error::TryRecvError::Empty) => return Some(messages),
                Err(mpsc::error::TryRecvError::Disconnected) => None,
            }
        } else {
            events.recv().await
        };
        match event? {
            LinkEvent::Opened(_) => {
                open = true;
                messages.clear();
            }
            LinkEvent::Data(d) if open => messages.push(d),
            // What a channel that closed already carried belongs to no link.
            LinkEvent::Data(_) => {}
            LinkEvent::Closed(_) => {
                open = false;
                messages.clear();
            }
        }
    }
}

/// The caller's end of the link channel as a byte stream, bridged to the session by two tasks: the channel's messages
/// are written into it, and what the caller writes leaves as messages of at most [`LINK_MESSAGE_MAX`] bytes. The stream
/// ends (the caller reads its end) when the channel closes, opens anew or the session ends; when the caller drops its
/// end, the bridge stops. Either way the events go back through `give_back`, so the next stream of the same connection
/// can wait for the channel's next open (the core closes the channel after every link and opens it again). `first`: the
/// messages that came before ([`next_open`]).
pub(crate) fn bridge<S>(mut events: mpsc::UnboundedReceiver<LinkEvent>, first: Vec<Waiting>, send: S, give_back: GiveBack) -> tokio::io::DuplexStream
where
    S: Fn(Vec<u8>) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>> + Send + Sync + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (caller, ours) = tokio::io::duplex(4 * LINK_MESSAGE_MAX);
    let (mut from_caller, mut to_caller) = tokio::io::split(ours);
    let stop = std::sync::Arc::new(tokio::sync::Notify::new());
    let stopped = stop.clone();
    tokio::spawn(async move {
        let mut opened = false;
        for d in first {
            // A caller that is gone already is noticed below.
            let _ = to_caller.write_all(&d.bytes).await;
        }
        loop {
            let ev = tokio::select! {
                ev = events.recv() => ev,
                _ = stopped.notified() => break,
            };
            match ev {
                Some(LinkEvent::Data(d)) => {
                    if to_caller.write_all(&d.bytes).await.is_err() {
                        break;
                    }
                }
                Some(LinkEvent::Closed(_)) | None => break,
                // A second open on the same connection starts another link; this stream belonged to the first.
                Some(LinkEvent::Opened(_)) => {
                    opened = true;
                    break;
                }
            }
        }
        // The caller's reads end here, also while the other task still holds the read half.
        let _ = to_caller.shutdown().await;
        give_back(LinkEvents { rx: events, opened });
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; LINK_MESSAGE_MAX];
        loop {
            match from_caller.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !send(buf[..n].to_vec()).await {
                        break;
                    }
                }
            }
        }
        // `notify_one` keeps the wake-up for a task that is not waiting yet.
        stop.notify_one();
    });
    caller
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn the_bridge_carries_messages_both_ways_and_ends_with_the_channel() {
        let (tx, rx) = mpsc::unbounded_channel();
        let sent = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let keep = sent.clone();
        let (back_tx, back_rx) = tokio::sync::oneshot::channel();
        let mut stream = bridge(
            rx,
            Vec::new(),
            move |m| {
                keep.lock().unwrap().push(m);
                Box::pin(async { true })
            },
            Box::new(move |e| {
                let _ = back_tx.send(e);
            }),
        );
        tx.send(data(b"hello ")).unwrap();
        tx.send(data(b"core")).unwrap();
        let mut got = vec![0u8; 10];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello core");
        // A write larger than one message leaves as several, none larger than the cap.
        let big = vec![7u8; LINK_MESSAGE_MAX * 2 + 5];
        stream.write_all(&big).await.unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while sent.lock().unwrap().iter().map(Vec::len).sum::<usize>() < big.len() {
            assert!(tokio::time::Instant::now() < deadline, "the bridge did not send everything");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let sent = sent.lock().unwrap().clone();
        assert!(sent.iter().all(|m| m.len() <= LINK_MESSAGE_MAX), "{:?}", sent.iter().map(Vec::len).collect::<Vec<_>>());
        assert_eq!(sent.concat(), big);
        tx.send(LinkEvent::Closed(event())).unwrap();
        let mut rest = Vec::new();
        assert_eq!(stream.read_to_end(&mut rest).await.unwrap(), 0, "the stream ends when the channel closes");
        // The events come back for the next stream, and the channel's next open reaches them.
        let mut back = back_rx.await.expect("the events come back");
        assert!(!back.opened);
        tx.send(LinkEvent::Opened(event())).unwrap();
        assert!(matches!(back.rx.recv().await, Some(LinkEvent::Opened(_))));
    }

    fn event() -> Waiting {
        Waiting::new(Vec::new(), &Arc::default())
    }

    fn data(b: &[u8]) -> LinkEvent {
        LinkEvent::Data(Waiting::new(b.to_vec(), &Arc::default()))
    }

    #[tokio::test]
    async fn messages_nobody_reads_are_bounded_and_end_the_link() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut dvc = LinkDvc::new(tx, Arc::default());
        dvc.start(1).unwrap();
        assert!(matches!(rx.recv().await, Some(LinkEvent::Opened(_))));
        // Read messages are not counted: more than the bound goes through.
        let message = vec![0u8; 1024 * 1024];
        for _ in 0..2 * LINK_WAITING_MAX / message.len() {
            dvc.process(1, &message).unwrap();
            assert!(matches!(rx.recv().await, Some(LinkEvent::Data(_))));
        }
        assert_eq!(dvc.waiting.load(Ordering::SeqCst), 0);
        // Pretend that all but one message of the bound waits already.
        dvc.waiting.store(LINK_WAITING_MAX - message.len() - EVENT_COST, Ordering::SeqCst);
        for _ in 0..3 {
            dvc.process(1, &message).unwrap();
        }
        assert!(matches!(rx.recv().await, Some(LinkEvent::Data(_))));
        assert!(matches!(rx.recv().await, Some(LinkEvent::Closed(_))));
        assert!(rx.try_recv().is_err(), "nothing is delivered after the end");
        // The channel's next opening starts a new link.
        dvc.waiting.store(0, Ordering::SeqCst);
        dvc.start(1).unwrap();
        dvc.process(1, b"again").unwrap();
        assert!(matches!(rx.recv().await, Some(LinkEvent::Opened(_))));
        assert!(matches!(rx.recv().await, Some(LinkEvent::Data(_))));
    }

    /// The queue is one for the connection, so its bound is too: opening the channel again, and events without bytes, count.
    #[test]
    fn every_opening_and_every_event_counts_against_one_bound() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let waiting = Arc::new(AtomicUsize::new(0));
        let message = vec![0u8; 1024 * 1024];
        for id in 0..100 {
            let mut dvc = LinkDvc::new(tx.clone(), waiting.clone());
            dvc.start(id).unwrap();
            for _ in 0..4 {
                dvc.process(id, &message).unwrap();
            }
            dvc.close(id);
        }
        assert!(waiting.load(Ordering::SeqCst) <= LINK_WAITING_MAX + EVENT_COST, "{}", waiting.load(Ordering::SeqCst));
        let mut events = 0;
        while rx.try_recv().is_ok() {
            events += 1;
        }
        assert!(events < 400, "{events}");
        assert_eq!(waiting.load(Ordering::SeqCst), 0);
        let mut dvc = LinkDvc::new(tx, waiting.clone());
        dvc.start(1).unwrap();
        let n = (0..LINK_WAITING_MAX).find(|_| {
            dvc.process(1, b"").unwrap();
            dvc.ended
        });
        assert!(n.is_some_and(|n| n <= LINK_WAITING_MAX / EVENT_COST), "{n:?}");
    }

    #[tokio::test]
    async fn a_new_open_ends_the_stream_and_is_remembered() {
        let (tx, rx) = mpsc::unbounded_channel();
        let (back_tx, back_rx) = tokio::sync::oneshot::channel();
        let mut stream = bridge(rx, Vec::new(), |_| Box::pin(async { true }), Box::new(move |e| drop(back_tx.send(e))));
        tx.send(LinkEvent::Opened(event())).unwrap();
        let mut rest = Vec::new();
        assert_eq!(stream.read_to_end(&mut rest).await.unwrap(), 0);
        assert!(back_rx.await.unwrap().opened, "the open that ended this stream starts the next one");
    }

    /// An opening that ended before the caller asked is not handed out (job-jyjg: the core before the update).
    #[tokio::test]
    async fn only_the_opening_that_is_open_now_counts() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        for e in [LinkEvent::Opened(event()), data(b"old"), LinkEvent::Closed(event()), LinkEvent::Opened(event()), data(b"new")] {
            tx.send(e).unwrap();
        }
        let first = next_open(&mut rx, false).await.expect("open");
        let mut stream = bridge(rx, first, |_| Box::pin(async { true }), Box::new(|_| {}));
        tx.send(data(b"er")).unwrap();
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"newer");

        // Closed since the open that was remembered: wait for the next one; an ended session ends the wait.
        let (tx, mut rx) = mpsc::unbounded_channel();
        tx.send(LinkEvent::Closed(event())).unwrap();
        let wait = tokio::time::timeout(std::time::Duration::from_millis(100), next_open(&mut rx, true)).await;
        assert!(wait.is_err(), "nothing is open");
        tx.send(LinkEvent::Opened(event())).unwrap();
        assert!(next_open(&mut rx, false).await.is_some_and(|m| m.is_empty()));
        drop(tx);
        assert!(next_open(&mut rx, false).await.is_none());
    }

    #[tokio::test]
    async fn dropping_the_stream_gives_the_events_back() {
        let (_tx, rx) = mpsc::unbounded_channel();
        let (back_tx, back_rx) = tokio::sync::oneshot::channel();
        let stream = bridge(rx, Vec::new(), |_| Box::pin(async { true }), Box::new(move |e| drop(back_tx.send(e))));
        drop(stream);
        let back = tokio::time::timeout(std::time::Duration::from_secs(5), back_rx).await.expect("given back").unwrap();
        assert!(!back.opened);
    }

    #[tokio::test]
    async fn a_failed_send_stops_the_bridge() {
        let (_tx, rx) = mpsc::unbounded_channel();
        let mut stream = bridge(rx, Vec::new(), |_| Box::pin(async { false }), Box::new(|_| {}));
        stream.write_all(b"x").await.unwrap();
        let mut rest = Vec::new();
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut rest)).await.expect("the stream ends").unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn the_end_of_the_session_ends_the_stream() {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut stream = bridge(rx, Vec::new(), |_| Box::pin(async { true }), Box::new(|_| {}));
        drop(tx);
        let mut rest = Vec::new();
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut rest)).await.expect("the stream ends").unwrap();
        assert_eq!(n, 0);
    }
}
