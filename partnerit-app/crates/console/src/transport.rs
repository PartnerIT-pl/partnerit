//! The task between a console's wire (a TCP connection or a serial port) and the core's terminal that shows it.
//!
//! Every queue has a limit, so neither end can fill the memory: what the device sends waits in the wire while the terminal
//! is busy, what is typed waits in the terminal's own queue while the device takes nothing, and answers to a Telnet server's
//! negotiation that it does not read end the session ([`REPLIES_WAITING`]).

use crate::serial::Port;
use crate::telnet::Telnet;
use partnerit_pty::server::{Core, Stream};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};

/// Bytes of answers to the Telnet server that may wait until it reads them.
const REPLIES_WAITING: usize = 64 * 1024;
/// How long a serial line is held in the BREAK state. Network devices ask for a quarter of a second or more.
const BREAK_LENGTH: Duration = Duration::from_millis(400);
/// Longest wait for the last bytes (a `quit` that was just typed) when a session is closed.
const LAST_WRITE: Duration = Duration::from_millis(500);

/// The far end of a console.
pub enum Far {
    Telnet(TcpStream),
    Serial(Port),
}

/// The code of an end nobody gave a reason for: the terminal was closed under the wire.
const UNKNOWN: &str = "ended";

/// Why a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End {
    /// For records and the window, the words of the desktops' ends where they mean the same: `client_disconnected` (the
    /// person), `agent_disconnected`, `login_ended`, `core_stopped`, `ended_all`, `host_refused`, `connection_closed` (the
    /// device closed the connection), `network_lost`, `port_gone` (the serial adapter is gone), `failed`, `ended` (no reason).
    /// It is also the close reason of the console's terminal (`partnerit_pty::server::Stream::why`), which the page reads.
    pub code: &'static str,
    /// The same in words (English).
    pub text: String,
}

enum Control {
    Break(oneshot::Sender<Result<(), String>>),
    Close,
}

/// The handle of a running wire.
pub struct Wire {
    control: mpsc::UnboundedSender<Control>,
    /// Set by whoever ends the wire first: its task, or [`Wire::close`].
    end: Arc<OnceLock<End>>,
    /// True once the task is over.
    done: watch::Receiver<bool>,
    echoes: Arc<AtomicBool>,
}

impl Wire {
    /// Sends a BREAK.
    pub async fn send_break(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        let gone = || "the session has ended".to_string();
        self.control.send(Control::Break(tx)).map_err(|_| gone())?;
        rx.await.map_err(|_| gone())?
    }

    /// Closes the wire; `code` and `why` are the end of the records, unless it has ended already.
    pub fn close(&self, code: &'static str, why: &str) {
        let _ = self.end.set(End { code, text: why.to_string() });
        let _ = self.control.send(Control::Close);
    }

    /// Why the wire ended or is being closed.
    pub fn end(&self) -> Option<End> {
        self.end.get().cloned()
    }

    /// Waits until the wire's task is over.
    pub async fn wait_ended(&self) -> End {
        let mut rx = self.done.clone();
        let _ = rx.wait_for(|done| *done).await;
        self.end().unwrap_or(End { code: UNKNOWN, text: "the session's task ended".into() })
    }

    /// Whether a Telnet server announced that it shows what is typed; true for a serial port, whose device decides by
    /// itself.
    pub fn echoes(&self) -> bool {
        self.echoes.load(Ordering::SeqCst)
    }
}

enum Io {
    Tcp(TcpStream),
    Serial(Port),
}

impl Io {
    async fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Io::Tcp(s) => loop {
                s.readable().await?;
                match s.try_read(buf) {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    r => return r,
                }
            },
            Io::Serial(p) => p.port.read(buf).await,
        }
    }

    async fn write(&self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Io::Tcp(s) => loop {
                s.writable().await?;
                match s.try_write(buf) {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    r => return r,
                }
            },
            Io::Serial(p) => p.port.write(buf).await,
        }
    }
}

/// Starts the terminal of `far` on `core` and the task that serves it. `shown` is what the terminal's record names as its
/// command. Returns the handle and the terminal's address.
pub fn start(core: &Core, far: Far, size: (u16, u16), labels: BTreeMap<String, String>, shown: Vec<String>) -> Result<(Wire, String), String> {
    let (out_tx, out_rx) = mpsc::channel(16);
    let (in_tx, in_rx) = mpsc::channel(16);
    let (size_tx, size_rx) = watch::channel(size);
    let (control, control_rx) = mpsc::unbounded_channel();
    let (done_tx, done) = watch::channel(false);
    let cell: Arc<OnceLock<End>> = Arc::default();
    let echoes = Arc::new(AtomicBool::new(matches!(far, Far::Serial(_))));
    let stop = control.clone();
    let (stopped, told) = (cell.clone(), cell.clone());
    let stream = Stream {
        output: out_rx,
        input: in_tx,
        size: size_tx,
        // The terminal was killed: the end of the login, or of the core.
        stop: Box::new(move || {
            let _ = stopped.set(End { code: UNKNOWN, text: "the terminal was closed".into() });
            let _ = stop.send(Control::Close);
        }),
        why: Box::new(move || told.get().map(|e| e.code).filter(|c| *c != UNKNOWN)),
    };
    let address = core.run_stream(shown, labels, size, stream)?;
    let (io, telnet, device) = match far {
        Far::Telnet(s) => {
            let _ = s.set_nodelay(true);
            (Io::Tcp(s), Some(Telnet::new(size)), None)
        }
        Far::Serial(p) => {
            let device = p.device.clone();
            (Io::Serial(p), None, Some(device))
        }
    };
    let task = Task { io, telnet, device, echoes: echoes.clone(), out: out_tx, typed: in_rx, size: size_rx, control: control_rx, waiting: Vec::new(), replies: 0 };
    let ended = cell.clone();
    tokio::spawn(async move {
        let mut task = task;
        let end = task.run().await;
        // Before the task's sender of output is dropped, which ends the terminal: its close reason is this end.
        let _ = ended.set(end);
        drop(task);
        done_tx.send_replace(true);
    });
    Ok((Wire { control, end: cell, done, echoes }, address))
}

struct Task {
    io: Io,
    telnet: Option<Telnet>,
    /// The device of a serial port.
    device: Option<String>,
    echoes: Arc<AtomicBool>,
    out: mpsc::Sender<Vec<u8>>,
    typed: mpsc::Receiver<Vec<u8>>,
    size: watch::Receiver<(u16, u16)>,
    control: mpsc::UnboundedReceiver<Control>,
    /// On its way to the device.
    waiting: Vec<u8>,
    /// How much of `waiting` are answers to the server's negotiation, at most.
    replies: usize,
}

enum Did {
    Read(std::io::Result<usize>),
    Wrote(std::io::Result<usize>),
    Typed(Option<Vec<u8>>),
    Sized,
    Control(Option<Control>),
}

impl Task {
    async fn run(&mut self) -> End {
        let mut buf = vec![0u8; 16 * 1024];
        let mut sizes = true;
        loop {
            let did = tokio::select! {
                biased;
                c = self.control.recv() => Did::Control(c),
                r = self.io.write(&self.waiting), if !self.waiting.is_empty() => Did::Wrote(r),
                // Nothing more is taken from the terminal while something still waits for the device.
                t = self.typed.recv(), if self.waiting.is_empty() => Did::Typed(t),
                s = self.size.changed(), if sizes => { sizes = s.is_ok(); Did::Sized }
                r = self.io.read(&mut buf) => Did::Read(r),
            };
            match did {
                Did::Control(None) => return End { code: UNKNOWN, text: "the session was dropped".into() },
                Did::Control(Some(Control::Close)) => {
                    self.last_write().await;
                    // The end is the one `close` gave.
                    return End { code: UNKNOWN, text: "the session was closed".into() };
                }
                Did::Control(Some(Control::Break(done))) => {
                    let r = self.send_break().await;
                    let _ = done.send(r);
                }
                Did::Wrote(Ok(n)) => {
                    self.waiting.drain(..n);
                    self.replies = self.replies.min(self.waiting.len());
                }
                Did::Wrote(Err(e)) => return self.lost(Some(e)),
                Did::Typed(None) => return End { code: UNKNOWN, text: "the terminal was closed".into() },
                Did::Typed(Some(b)) => match &self.telnet {
                    Some(t) => self.waiting.extend(t.typed(&b)),
                    None => self.waiting.extend(b),
                },
                Did::Sized => {
                    let size = *self.size.borrow_and_update();
                    if let Some(t) = &mut self.telnet {
                        self.waiting.extend(t.resize(size));
                    }
                }
                Did::Read(Ok(0)) => return self.lost(None),
                Did::Read(Err(e)) => return self.lost(Some(e)),
                Did::Read(Ok(n)) => {
                    let output = match &mut self.telnet {
                        None => buf[..n].to_vec(),
                        Some(t) => {
                            let r = t.receive(&buf[..n]);
                            self.echoes.store(t.server_echoes(), Ordering::SeqCst);
                            self.replies += r.reply.len();
                            self.waiting.extend(r.reply);
                            if self.replies > REPLIES_WAITING {
                                return End { code: "failed", text: "the Telnet server asked for options without end and read no answer".into() };
                            }
                            r.output
                        }
                    };
                    if !output.is_empty() && !self.show(output).await {
                        return End { code: UNKNOWN, text: "the terminal was closed".into() };
                    }
                }
            }
        }
    }

    /// Gives output to the terminal; the wait for a busy terminal ends with a close.
    async fn show(&mut self, output: Vec<u8>) -> bool {
        self.out.send(output).await.is_ok()
    }

    async fn last_write(&mut self) {
        let mut rest = std::mem::take(&mut self.waiting);
        while let Ok(b) = self.typed.try_recv() {
            rest.extend(self.telnet.as_ref().map_or_else(|| b.clone(), |t| t.typed(&b)));
        }
        let io = &self.io;
        let _ = tokio::time::timeout(LAST_WRITE, async {
            let mut at = 0;
            while at < rest.len() {
                match io.write(&rest[at..]).await {
                    Ok(n) if n > 0 => at += n,
                    _ => return,
                }
            }
        })
        .await;
    }

    async fn send_break(&mut self) -> Result<(), String> {
        match &self.io {
            Io::Tcp(_) => {
                self.waiting.extend(Telnet::brk());
                Ok(())
            }
            Io::Serial(p) => {
                p.port.set_break(true).map_err(|e| format!("the port cannot send a BREAK ({e})"))?;
                tokio::time::sleep(BREAK_LENGTH).await;
                p.port.set_break(false).map_err(|e| format!("the BREAK could not be ended ({e})"))
            }
        }
    }

    fn lost(&self, e: Option<std::io::Error>) -> End {
        let reason = e.as_ref().map(|e| format!(" ({e})")).unwrap_or_default();
        match &self.device {
            Some(d) if cfg!(unix) && !std::path::Path::new(d).exists() => End { code: "port_gone", text: format!("the serial port {d} is gone: the adapter was unplugged") },
            Some(d) => End { code: "failed", text: format!("the serial port {d} could not be read any more{reason}") },
            None if e.is_none() => End { code: "connection_closed", text: "the device closed the connection".into() },
            None => End { code: "network_lost", text: format!("the connection was lost{reason}") },
        }
    }
}
