//! The RDP link of a core on Windows (work package 9.12b; spike 9.0f, `docs/spikes/rdp-link.md`).
//!
//! A window on another computer logs on to this account's Windows session over RDP (`partnerit-rdp`, with the link
//! channel registered) and its link runs over a dynamic virtual channel of that same connection. The account's core
//! opens the channel's server end in its own session with `WTSVirtualChannelOpenEx(WTS_CURRENT_SESSION,
//! "PartnerIT::Link", WTS_CHANNEL_OPTION_DYNAMIC)`: the open succeeds only while an RDP client is connected to the
//! session, so a thread tries it every [`RETRY`] and, once it is open, serves one link on it like every other link
//! ([`crate::Links`], the transport stated by the core: `rdp`). When the RDP connection ends (the window disconnects the
//! session; it does not log it off), the channel breaks, the link ends as a break, and the thread opens the channel
//! again for the next connection. The core, its terminals and its agents keep running in the disconnected session, and
//! the next link resumes the window session (`window_session`).
//!
//! The channel's file handle (`WTSVirtualChannelQuery(WTSVirtualFileHandle)`, duplicated) is opened for overlapped
//! I/O. Each read gives one CHANNEL_PDU_HEADER (the message's total length, flags FIRST and LAST) and a chunk of at
//! most 1590 bytes; the message is reassembled by the header. A write of a whole buffer becomes one DVC message (the
//! spike wrote 16 MiB in one piece); the link is a byte stream, so a short write simply continues in another message.
//! The open fails with 2250 (the session has no RDP connection), 1 (the session is on the console) or 233 (the
//! connection went away); each is waited out.
//!
//! Only the account's core does this (`serve` of the account's places): a test or development core does not take the
//! session's one channel.

use crate::Links;
use partnerit_link::{Incoming, Stated, Transport};
use partnerit_services::rt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use windows_sys::Win32::Foundation::{CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, ERROR_IO_PENDING, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::RemoteDesktop::{
    WTSFreeMemory, WTSVirtualChannelClose, WTSVirtualChannelOpenEx, WTSVirtualChannelQuery, WTSVirtualFileHandle, CHANNEL_FLAG_FIRST,
    CHANNEL_FLAG_LAST, WTS_CHANNEL_OPTION_DYNAMIC, WTS_CURRENT_SESSION,
};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcess};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

/// The channel's name, NUL-terminated (`partnerit_rdp::LINK_CHANNEL` on the window's side).
const CHANNEL: &[u8] = b"PartnerIT::Link\0";
/// How often a closed channel is tried again (spike: an open after a new connection took 0-250 ms).
const RETRY: Duration = Duration::from_millis(250);
/// The largest message the core writes: the window's side keeps the same cap, so the link's own streams interleave on
/// the channel (spike: a ping behind 32 MiB waited up to 288 ms).
const MESSAGE_MAX: usize = 64 * 1024;
/// A read buffer: one header and one chunk need 1598 bytes.
const READ_BUFFER: usize = 64 * 1024;

/// Starts the thread that serves the RDP link of this session for as long as the core runs.
pub(crate) fn spawn(links: Links) {
    let started = std::thread::Builder::new().name("partnerit-rdp-link".into()).spawn(move || channel_loop(links));
    if let Err(e) = started {
        eprintln!("[PartnerIT] the RDP link could not start: {e}");
    }
}

fn channel_loop(links: Links) {
    // Only changes are logged: the open fails every quarter of a second while no RDP client is connected.
    let mut last_error: Option<i32> = None;
    loop {
        match Channel::open() {
            Ok(channel) => {
                last_error = None;
                eprintln!("[PartnerIT] the RDP link channel is open");
                serve_channel(&links, Arc::new(channel));
                eprintln!("[PartnerIT] the RDP link channel closed");
            }
            Err(e) => {
                let code = e.raw_os_error().unwrap_or(-1);
                if last_error != Some(code) {
                    eprintln!("[PartnerIT] the RDP link channel is not open ({e}); trying again");
                    last_error = Some(code);
                }
                std::thread::sleep(RETRY);
            }
        }
    }
}

/// Serves one link on an open channel; returns when the channel broke or the link ended, with the channel closed.
fn serve_channel(links: &Links, channel: Arc<Channel>) {
    let (link_side, ours) = tokio::io::duplex(4 * MESSAGE_MAX);
    let (mut from_link, mut to_link) = tokio::io::split(ours);
    let (r, w) = tokio::io::split(link_side);
    // Only this core opened the channel, in its own session: the transport is the core's knowledge, never a statement
    // on the stream (`partnerit_link` refuses `rdp` stated there). The RDP logon is the connection's authentication.
    let incoming = Incoming { stated: Stated::ByCore(Transport::Rdp), binding: Vec::new(), source: "rdp".into(), authority: None };
    // The handshake starts with the window's first message, not with the open channel: the core opens the channel as
    // soon as the session has a connection, and after a refused handshake it opens it again at once, while the window
    // may still be running its worker job (`pair --for`) for many seconds. Started earlier, the handshake's time limit
    // would run out before the window speaks. The window always writes first (its hello).
    let mut serve = Some((links.clone(), r, w, incoming));
    let channel_ended = Arc::new(tokio::sync::Notify::new());
    let reader = {
        let (channel, ended) = (channel.clone(), channel_ended.clone());
        std::thread::Builder::new().name("partnerit-rdp-read".into()).spawn(move || {
            let mut buf = vec![0u8; READ_BUFFER];
            loop {
                let message = match channel.read_message(&mut buf) {
                    Ok(m) => m,
                    Err(e) => {
                        if !channel.closing.load(Ordering::SeqCst) {
                            eprintln!("[PartnerIT] the RDP link channel ended: {e}");
                        }
                        break;
                    }
                };
                if let Some((links, r, w, incoming)) = serve.take() {
                    rt::spawn(links.serve(r, w, incoming, || {}));
                }
                if rt::block_on(to_link.write_all(&message)).is_err() {
                    break;
                }
            }
            // The link reads its end here: a break of the connection.
            let _ = rt::block_on(to_link.shutdown());
            ended.notify_one();
        })
    };
    let reader = match reader {
        Ok(r) => Some(r),
        Err(e) => {
            eprintln!("[PartnerIT] the RDP link could not start reading: {e}");
            None
        }
    };
    if reader.is_some() {
        let mut buf = vec![0u8; MESSAGE_MAX];
        loop {
            // Also stops when the channel broke while the link still holds its end.
            let read = rt::block_on(async {
                tokio::select! {
                    r = from_link.read(&mut buf) => Some(r),
                    _ = channel_ended.notified() => None,
                }
            });
            let n = match read {
                Some(Ok(n)) if n > 0 => n,
                _ => break,
            };
            if let Err(e) = channel.write_all(&buf[..n]) {
                eprintln!("[PartnerIT] the RDP link channel could not be written: {e}");
                break;
            }
        }
    }
    // The link ended, or the channel did: the reader's pending read is cancelled and the handles close.
    // A read started between the reader's check of `closing` and the cancel would wait for the next message: the cancel
    // is repeated until the reader has ended.
    channel.close_io();
    if let Some(reader) = reader {
        while !reader.is_finished() {
            std::thread::sleep(Duration::from_millis(50));
            channel.close_io();
        }
        let _ = reader.join();
    }
    drop(from_link);
}

/// The open server end of the link channel.
struct Channel {
    wts: HANDLE,
    file: HANDLE,
    read_event: HANDLE,
    write_event: HANDLE,
    /// One writer at a time (the writer runs on one thread; the lock keeps it so if that changes).
    write_lock: Mutex<()>,
    /// Set when the core closes the channel itself, so the cancelled read is not reported as an error.
    closing: AtomicBool,
}

// The handles are used from the reader thread and the serving thread; reads and writes each have their own event and
// OVERLAPPED, as the spike did.
unsafe impl Send for Channel {}
unsafe impl Sync for Channel {}

impl Drop for Channel {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.file);
            CloseHandle(self.read_event);
            CloseHandle(self.write_event);
            WTSVirtualChannelClose(self.wts);
        }
    }
}

impl Channel {
    fn open() -> io::Result<Channel> {
        let wts = unsafe { WTSVirtualChannelOpenEx(WTS_CURRENT_SESSION, CHANNEL.as_ptr(), WTS_CHANNEL_OPTION_DYNAMIC) };
        if wts.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut p: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        if unsafe { WTSVirtualChannelQuery(wts, WTSVirtualFileHandle, &mut p, &mut len) } == 0 {
            let e = io::Error::last_os_error();
            unsafe { WTSVirtualChannelClose(wts) };
            return Err(e);
        }
        if p.is_null() || (len as usize) < std::mem::size_of::<HANDLE>() {
            unsafe {
                WTSFreeMemory(p);
                WTSVirtualChannelClose(wts);
            }
            return Err(io::Error::other("the RDP channel gave no file handle"));
        }
        // The buffer holds the channel's file handle; it belongs to the channel, so a duplicate is kept.
        let raw = unsafe { std::ptr::read_unaligned(p as *const HANDLE) };
        let mut file: HANDLE = std::ptr::null_mut();
        let ok = unsafe { DuplicateHandle(GetCurrentProcess(), raw, GetCurrentProcess(), &mut file, 0, 0, DUPLICATE_SAME_ACCESS) };
        unsafe { WTSFreeMemory(p) };
        if ok == 0 {
            let e = io::Error::last_os_error();
            unsafe { WTSVirtualChannelClose(wts) };
            return Err(e);
        }
        let read_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        let write_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if read_event.is_null() || write_event.is_null() {
            let e = io::Error::last_os_error();
            unsafe {
                if !read_event.is_null() {
                    CloseHandle(read_event);
                }
                if !write_event.is_null() {
                    CloseHandle(write_event);
                }
                CloseHandle(file);
                WTSVirtualChannelClose(wts);
            }
            return Err(e);
        }
        Ok(Channel { wts, file, read_event, write_event, write_lock: Mutex::new(()), closing: AtomicBool::new(false) })
    }

    /// One overlapped operation on the channel's file handle, waited for.
    fn io_wait(&self, event: HANDLE, op: impl FnOnce(*mut OVERLAPPED) -> i32) -> io::Result<u32> {
        let mut ov = OVERLAPPED { hEvent: event, ..Default::default() };
        if op(&mut ov) == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(e);
            }
        }
        let mut n = 0u32;
        if unsafe { GetOverlappedResult(self.file, &ov, &mut n, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n)
    }

    /// One DVC message: reads of a CHANNEL_PDU_HEADER and a chunk until the chunk flagged LAST.
    fn read_message(&self, buf: &mut [u8]) -> io::Result<Vec<u8>> {
        let mut message = Vec::new();
        loop {
            if self.closing.load(Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "the channel is closing"));
            }
            let n = self.io_wait(self.read_event, |ov| unsafe { ReadFile(self.file, buf.as_mut_ptr(), buf.len() as u32, std::ptr::null_mut(), ov) })? as usize;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "a read of 0 bytes"));
            }
            if n < 8 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("a read of {n} bytes, shorter than the channel header")));
            }
            let total = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let flags = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            if flags & CHANNEL_FLAG_FIRST != 0 {
                message.clear();
                // The header's length is the peer's claim: reserve at most what one message may sensibly be.
                message.reserve(total.min(16 << 20));
            }
            message.extend_from_slice(&buf[8..n]);
            if flags & CHANNEL_FLAG_LAST != 0 {
                return Ok(message);
            }
        }
    }

    fn write_all(&self, data: &[u8]) -> io::Result<()> {
        let _held = self.write_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut off = 0usize;
        while off < data.len() {
            if self.closing.load(Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "the channel is closing"));
            }
            let rest = &data[off..];
            let n = self.io_wait(self.write_event, |ov| unsafe { WriteFile(self.file, rest.as_ptr(), rest.len() as u32, std::ptr::null_mut(), ov) })? as usize;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "a write of 0 bytes"));
            }
            off += n;
        }
        Ok(())
    }

    /// Cancels the pending I/O; the handles close when the last reference drops.
    fn close_io(&self) {
        self.closing.store(true, Ordering::SeqCst);
        unsafe { CancelIoEx(self.file, std::ptr::null()) };
    }
}
