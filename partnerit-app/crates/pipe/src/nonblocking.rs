//! The asynchronous server and client (tokio).

use crate::{check_name, process_is_this_user, raw, OwnerOnly};
use std::ffi::{c_void, OsStr};
use std::io;
use std::time::{Duration, Instant};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};

/// How long a client waits while every instance of the pipe is busy (the server makes the next one at once).
const BUSY_WAIT: Duration = Duration::from_secs(5);

fn instance(name: &str, d: &OwnerOnly, first: bool) -> io::Result<NamedPipeServer> {
    let mut sa: SECURITY_ATTRIBUTES = d.attributes();
    let mut o = ServerOptions::new();
    o.first_pipe_instance(first).reject_remote_clients(true);
    // SAFETY: `sa` and the descriptor it points to are valid for the call.
    unsafe { o.create_with_security_attributes_raw(OsStr::new(name), (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>()) }
}

/// A pipe server that only this user can reach (see the crate).
pub struct Listener {
    name: String,
    descriptor: OwnerOnly,
    /// The instance waiting for the next client.
    next: NamedPipeServer,
}

impl Listener {
    /// Creates the pipe `name` (`\\.\pipe\…`) for this user only. A name that any process already uses is refused
    /// (`AlreadyExists`).
    pub fn bind(name: &str) -> io::Result<Listener> {
        check_name(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let descriptor = OwnerOnly::new()?;
        let next = instance(name, &descriptor, true).map_err(|e| {
            if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                io::Error::new(io::ErrorKind::AlreadyExists, format!("another process already has a pipe named {name}"))
            } else {
                e
            }
        })?;
        Ok(Listener { name: name.to_string(), descriptor, next })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The next client whose process runs as this user, with its process id. A client of another user, or one whose
    /// user cannot be read, is disconnected and the wait goes on.
    pub async fn accept(&mut self) -> io::Result<(NamedPipeServer, u32)> {
        loop {
            let r = self.next.connect().await;
            // The next instance exists before the connected one is handed over, so the name always has one of ours.
            let fresh = instance(&self.name, &self.descriptor, false)?;
            let connected = std::mem::replace(&mut self.next, fresh);
            if r.is_err() {
                // The client went away before the connection was complete.
                continue;
            }
            let Ok(pid) = client_pid(&connected) else { continue };
            if process_is_this_user(pid).unwrap_or(false) {
                return Ok((connected, pid));
            }
        }
    }
}

/// The process id of the client connected to a server instance.
pub fn client_pid(p: &NamedPipeServer) -> io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: a valid pipe handle and an out-parameter.
    if unsafe { GetNamedPipeClientProcessId(raw(p), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// The process id of the server of a client's pipe.
pub fn server_pid(p: &NamedPipeClient) -> io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: a valid pipe handle and an out-parameter.
    if unsafe { GetNamedPipeServerProcessId(raw(p), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// Connects to the pipe `name` and checks that its server runs as this user; gives the server's process id. Waits a
/// little while every instance is busy.
pub async fn connect(name: &str) -> io::Result<(NamedPipeClient, u32)> {
    let deadline = Instant::now() + BUSY_WAIT;
    let client = loop {
        match ClientOptions::new().open(name) {
            Ok(c) => break c,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(e) => return Err(e),
        }
    };
    let pid = server_pid(&client)?;
    if !process_is_this_user(pid).unwrap_or(false) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("the process serving {name} does not run as this user")));
    }
    Ok((client, pid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_client_of_this_user_reaches_the_server_and_the_name_cannot_be_taken_twice() {
        let name = crate::random_name("partnerit-pipe-test");
        let mut l = Listener::bind(&name).unwrap();
        assert_eq!(Listener::bind(&name).err().map(|e| e.kind()), Some(io::ErrorKind::AlreadyExists));
        let server = tokio::spawn(async move {
            let (mut s, pid) = l.accept().await.unwrap();
            assert_eq!(pid, std::process::id());
            let mut b = [0u8; 5];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&b).await.unwrap();
        });
        let (mut c, pid) = connect(&name).await.unwrap();
        assert_eq!(pid, std::process::id());
        c.write_all(b"hello").await.unwrap();
        let mut b = [0u8; 5];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
        server.await.unwrap();
    }
}
