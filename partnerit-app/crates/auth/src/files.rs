//! The application's data directory: the device identity and its key, the cached ticket and the cached public keys.
//! Files are created with mode 0600 (the directory with 0700) at creation time, never loosened and tightened later.
//! On Windows the permissions of the user's profile directory apply.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::AuthError;

pub(crate) const DEVICE_FILE: &str = "device.json";
/// The secret half of the device's key (`device_key.rs`).
pub(crate) const DEVICE_KEY_FILE: &str = "device-key.json";
pub(crate) const TICKET_FILE: &str = "ticket.json";
pub(crate) const KEYS_FILE: &str = "jwks.json";

#[derive(Debug, Clone)]
pub(crate) struct DataDir(PathBuf);

fn storage(error: std::io::Error) -> AuthError {
    AuthError::Storage(format!("file access failed: {:?}", error.kind()))
}

impl DataDir {
    pub fn create(path: &Path) -> Result<Self, AuthError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().recursive(true).mode(0o700).create(path).map_err(storage)?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(path).map_err(storage)?;
        Ok(DataDir(path.to_path_buf()))
    }

    pub fn read(&self, name: &str) -> Result<Option<String>, AuthError> {
        match fs::read_to_string(self.0.join(name)) {
            Ok(text) => Ok(Some(text)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(storage(error)),
        }
    }

    /// Writes through a temporary file and a rename, so that a crash leaves the old content or the new, never a half.
    pub fn write(&self, name: &str, text: &str) -> Result<(), AuthError> {
        let temporary = self.0.join(format!(".{name}.tmp"));
        let _ = fs::remove_file(&temporary);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(storage)?;
        file.write_all(text.as_bytes()).map_err(storage)?;
        file.sync_all().map_err(storage)?;
        drop(file);
        fs::rename(&temporary, self.0.join(name)).map_err(storage)
    }

    pub fn remove(&self, name: &str) -> Result<(), AuthError> {
        match fs::remove_file(self.0.join(name)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(storage(error)),
        }
    }
}
