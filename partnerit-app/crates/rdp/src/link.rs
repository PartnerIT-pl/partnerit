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
use tokio::sync::mpsc;

/// The name of the link's dynamic virtual channel; the core opens its server end under the same name.
pub const LINK_CHANNEL: &str = "PartnerIT::Link";
/// The largest DVC message the client sends on the link channel (spike: 16-64 KiB keeps the channel interleaved).
pub const LINK_MESSAGE_MAX: usize = 64 * 1024;

/// What happened on the link channel.
#[derive(Debug)]
pub(crate) enum LinkEvent {
    /// The server created the channel (the process in the session opened it).
    Opened,
    /// One whole DVC message.
    Data(Vec<u8>),
    /// The server closed the channel (the process in the session closed it, or ended).
    Closed,
}

pub(crate) struct LinkDvc {
    tx: mpsc::UnboundedSender<LinkEvent>,
}

impl LinkDvc {
    pub(crate) fn new(tx: mpsc::UnboundedSender<LinkEvent>) -> LinkDvc {
        LinkDvc { tx }
    }
}

impl_as_any!(LinkDvc);

impl DvcProcessor for LinkDvc {
    fn channel_name(&self) -> &str {
        LINK_CHANNEL
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        tracing::info!(target: "partnerit_rdp", "the link channel was opened by the server (id {channel_id})");
        let _ = self.tx.send(LinkEvent::Opened);
        Ok(Vec::new())
    }

    fn process(&mut self, _channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        let _ = self.tx.send(LinkEvent::Data(payload.to_vec()));
        Ok(Vec::new())
    }

    fn close(&mut self, channel_id: u32) {
        tracing::info!(target: "partnerit_rdp", "the link channel was closed by the server (id {channel_id})");
        let _ = self.tx.send(LinkEvent::Closed);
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

/// The caller's end of the link channel as a byte stream, bridged to the session by two tasks: the channel's messages
/// are written into it, and what the caller writes leaves as messages of at most [`LINK_MESSAGE_MAX`] bytes. The stream
/// ends (the caller reads its end) when the channel closes, opens anew or the session ends; when the caller drops its
/// end, the bridge stops. Either way the events go back through `give_back`, so the next stream of the same connection
/// can wait for the channel's next open (the core closes the channel after every link and opens it again).
pub(crate) fn bridge<S>(mut events: mpsc::UnboundedReceiver<LinkEvent>, send: S, give_back: GiveBack) -> tokio::io::DuplexStream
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
        loop {
            let ev = tokio::select! {
                ev = events.recv() => ev,
                _ = stopped.notified() => break,
            };
            match ev {
                Some(LinkEvent::Data(d)) => {
                    if to_caller.write_all(&d).await.is_err() {
                        break;
                    }
                }
                Some(LinkEvent::Closed) | None => break,
                // A second open on the same connection starts another link; this stream belonged to the first.
                Some(LinkEvent::Opened) => {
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
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn the_bridge_carries_messages_both_ways_and_ends_with_the_channel() {
        let (tx, rx) = mpsc::unbounded_channel();
        let sent = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let keep = sent.clone();
        let (back_tx, back_rx) = tokio::sync::oneshot::channel();
        let mut stream = bridge(
            rx,
            move |m| {
                keep.lock().unwrap().push(m);
                Box::pin(async { true })
            },
            Box::new(move |e| {
                let _ = back_tx.send(e);
            }),
        );
        tx.send(LinkEvent::Data(b"hello ".to_vec())).unwrap();
        tx.send(LinkEvent::Data(b"core".to_vec())).unwrap();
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
        tx.send(LinkEvent::Closed).unwrap();
        let mut rest = Vec::new();
        assert_eq!(stream.read_to_end(&mut rest).await.unwrap(), 0, "the stream ends when the channel closes");
        // The events come back for the next stream, and the channel's next open reaches them.
        let mut back = back_rx.await.expect("the events come back");
        assert!(!back.opened);
        tx.send(LinkEvent::Opened).unwrap();
        assert!(matches!(back.rx.recv().await, Some(LinkEvent::Opened)));
    }

    #[tokio::test]
    async fn a_new_open_ends_the_stream_and_is_remembered() {
        let (tx, rx) = mpsc::unbounded_channel();
        let (back_tx, back_rx) = tokio::sync::oneshot::channel();
        let mut stream = bridge(rx, |_| Box::pin(async { true }), Box::new(move |e| drop(back_tx.send(e))));
        tx.send(LinkEvent::Opened).unwrap();
        let mut rest = Vec::new();
        assert_eq!(stream.read_to_end(&mut rest).await.unwrap(), 0);
        assert!(back_rx.await.unwrap().opened, "the open that ended this stream starts the next one");
    }

    #[tokio::test]
    async fn dropping_the_stream_gives_the_events_back() {
        let (_tx, rx) = mpsc::unbounded_channel();
        let (back_tx, back_rx) = tokio::sync::oneshot::channel();
        let stream = bridge(rx, |_| Box::pin(async { true }), Box::new(move |e| drop(back_tx.send(e))));
        drop(stream);
        let back = tokio::time::timeout(std::time::Duration::from_secs(5), back_rx).await.expect("given back").unwrap();
        assert!(!back.opened);
    }

    #[tokio::test]
    async fn a_failed_send_stops_the_bridge() {
        let (_tx, rx) = mpsc::unbounded_channel();
        let mut stream = bridge(rx, |_| Box::pin(async { false }), Box::new(|_| {}));
        stream.write_all(b"x").await.unwrap();
        let mut rest = Vec::new();
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut rest)).await.expect("the stream ends").unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn the_end_of_the_session_ends_the_stream() {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut stream = bridge(rx, |_| Box::pin(async { true }), Box::new(|_| {}));
        drop(tx);
        let mut rest = Vec::new();
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut rest)).await.expect("the stream ends").unwrap();
        assert_eq!(n, 0);
    }
}
