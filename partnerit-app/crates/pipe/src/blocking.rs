//! The blocking client of the helper programs (the askpass mode of `partnerit-ssh`, `partnerit-mcp-bridge`, `partnerit-hook-bridge`).
//!
//! The handle is opened for overlapped I/O although every call blocks: a pipe handle opened for synchronous I/O
//! serialises its calls, so a read waiting in one thread would hold back a write from another (the MCP bridge copies
//! both ways at once). Each call waits for its own completion, optionally with a time limit.
//!
//! A named pipe has no half-close: a client that has nothing more to send can only close the whole connection.

use crate::{owned, process_is_this_user, raw, wide};
use std::io::{self, Read, Write};
use std::os::windows::io::OwnedHandle;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};

/// How long [`PipeFile::open`] waits while every instance of the pipe is busy.
const BUSY_WAIT: Duration = Duration::from_secs(5);

/// A client's end of a named pipe (see the module).
pub struct PipeFile {
    handle: OwnedHandle,
    read_timeout: Mutex<Option<Duration>>,
    write_timeout: Mutex<Option<Duration>>,
}

impl PipeFile {
    /// Opens the pipe `name` and checks that its server runs as this user. The server cannot act as this process
    /// (identification level only).
    pub fn open(name: &str) -> io::Result<PipeFile> {
        let w = wide(name);
        let deadline = Instant::now() + BUSY_WAIT;
        let handle = loop {
            // SAFETY: a NUL-terminated name; no security attributes, no template.
            let h = unsafe {
                CreateFileW(
                    w.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    std::ptr::null_mut(),
                )
            };
            match owned(h) {
                Ok(h) => break h,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && Instant::now() < deadline => {
                    // SAFETY: a NUL-terminated name.
                    unsafe { WaitNamedPipeW(w.as_ptr(), 200) };
                }
                Err(e) => return Err(e),
            }
        };
        let mut pid = 0u32;
        // SAFETY: a valid pipe handle and an out-parameter.
        if unsafe { GetNamedPipeServerProcessId(raw(&handle), &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if !process_is_this_user(pid).unwrap_or(false) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("the process serving {name} does not run as this user")));
        }
        Ok(PipeFile { handle, read_timeout: Mutex::new(None), write_timeout: Mutex::new(None) })
    }

    /// The longest a read waits (`None`: no limit); a read that takes longer fails with `TimedOut`.
    pub fn set_read_timeout(&self, t: Option<Duration>) {
        *self.read_timeout.lock().unwrap_or_else(|p| p.into_inner()) = t;
    }

    /// The longest a write waits (`None`: no limit).
    pub fn set_write_timeout(&self, t: Option<Duration>) {
        *self.write_timeout.lock().unwrap_or_else(|p| p.into_inner()) = t;
    }

    /// One read or write, waited for.
    fn transfer(&self, read: bool, ptr: *mut u8, len: usize, timeout: Option<Duration>) -> io::Result<usize> {
        let h = raw(&self.handle);
        // SAFETY: no attributes, manual reset, not set, no name.
        let event = owned(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) })?;
        let mut ov = OVERLAPPED { hEvent: raw(&event), ..Default::default() };
        let len = len.min(u32::MAX as usize) as u32;
        // SAFETY: the buffer and the OVERLAPPED stay valid until the operation has completed (waited for below, also
        // after a cancel).
        let ok = unsafe {
            if read {
                ReadFile(h, ptr, len, std::ptr::null_mut(), &mut ov)
            } else {
                WriteFile(h, ptr, len, std::ptr::null_mut(), &mut ov)
            }
        };
        if ok == 0 {
            // SAFETY: no preconditions.
            let e = unsafe { GetLastError() };
            if e != ERROR_IO_PENDING {
                return ended(read, e);
            }
        }
        let ms = timeout.map(|t| t.as_millis().min(u128::from(INFINITE - 1)) as u32).unwrap_or(INFINITE);
        // SAFETY: a valid event handle.
        if unsafe { WaitForSingleObject(raw(&event), ms) } == WAIT_TIMEOUT {
            let mut n = 0u32;
            // SAFETY: the operation of this OVERLAPPED; waiting for it after the cancel keeps the buffer in use until
            // the system is done with it.
            unsafe {
                CancelIoEx(h, &ov);
                GetOverlappedResult(h, &ov, &mut n, 1);
            }
            return Err(io::Error::new(io::ErrorKind::TimedOut, "the pipe did not answer in time"));
        }
        let mut n = 0u32;
        // SAFETY: the operation of this OVERLAPPED, completed.
        if unsafe { GetOverlappedResult(h, &ov, &mut n, 1) } == 0 {
            // SAFETY: no preconditions.
            return ended(read, unsafe { GetLastError() });
        }
        Ok(n as usize)
    }
}

/// A closed pipe: the end of the data for a read, a broken pipe for a write.
fn ended(read: bool, e: u32) -> io::Result<usize> {
    match e {
        ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA if read => Ok(0),
        ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

impl Read for &PipeFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let t = *self.read_timeout.lock().unwrap_or_else(|p| p.into_inner());
        self.transfer(true, buf.as_mut_ptr(), buf.len(), t)
    }
}

impl Write for &PipeFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let t = *self.write_timeout.lock().unwrap_or_else(|p| p.into_inner());
        // WriteFile only reads the buffer.
        self.transfer(false, buf.as_ptr() as *mut u8, buf.len(), t)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for PipeFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }
}

impl Write for PipeFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
