//! The listening socket on Linux and macOS: a Unix socket at the path given on the command line, in a directory that
//! only this user can enter, with mode 0600, removed when the core exits.

use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Longest socket path that works on Linux (108 bytes with the terminating NUL) and macOS (104).
const MAX_PATH: usize = 103;

/// Removes the socket when dropped, if the file at the path is still the socket this process made.
pub struct SocketGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Ok(m) = std::fs::symlink_metadata(&self.path) {
            if m.dev() == self.dev && m.ino() == self.ino {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

/// Binds the socket after checking the directory: it must be a real directory (not a link), owned by this user and
/// closed to the group and others. A socket left by a core that was killed is replaced; a socket somebody listens
/// on, or any other file at the path, is refused.
pub fn bind_private(path: &Path) -> Result<(Listener, SocketGuard), String> {
    if !path.is_absolute() {
        return Err(format!("the socket path {} is not absolute", path.display()));
    }
    let len = path.as_os_str().len();
    if len > MAX_PATH {
        return Err(format!("the socket path is {len} bytes long; the limit is {MAX_PATH}"));
    }
    let dir = path.parent().ok_or("the socket path has no directory")?;
    let m = std::fs::symlink_metadata(dir).map_err(|e| format!("the socket directory {}: {e}", dir.display()))?;
    let me = unsafe { libc::geteuid() };
    if !m.file_type().is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    if m.uid() != me {
        return Err(format!("{} is not owned by this user", dir.display()));
    }
    if m.mode() & 0o077 != 0 {
        return Err(format!("{} is open to other users (mode {:o}); it must be 0700", dir.display(), m.mode() & 0o777));
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()) => {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(format!("another process is listening on {}", path.display()));
            }
            std::fs::remove_file(path).map_err(|e| format!("cannot remove the old socket {}: {e}", path.display()))?;
        }
        Ok(_) => return Err(format!("{} exists and is not a socket", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    // The directory is 0700 and ours (checked above), so nobody else can reach the socket in the moment between the bind
    // and the chmod. The process umask is not touched: it is shared with every other thread.
    let bound = std::os::unix::net::UnixListener::bind(path);
    let listener = bound.map_err(|e| format!("cannot listen on {}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| format!("chmod {}: {e}", path.display()))?;
    let m = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let guard = SocketGuard { path: path.to_path_buf(), dev: m.dev(), ino: m.ino() };
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let listener = tokio::net::UnixListener::from_std(listener).map_err(|e| e.to_string())?;
    Ok((Listener(listener), guard))
}

/// The bound socket.
pub struct Listener(tokio::net::UnixListener);

pub type Reader = tokio::net::unix::OwnedReadHalf;
pub type Writer = tokio::net::unix::OwnedWriteHalf;

impl Listener {
    /// The next client, as its two halves.
    pub async fn accept(&mut self) -> io::Result<(Reader, Writer)> {
        let (stream, _) = self.0.accept().await?;
        Ok(stream.into_split())
    }
}
