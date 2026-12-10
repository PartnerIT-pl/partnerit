//! Typed records of the core API (`partnerit-core/PROTOCOL.md`). Unknown fields are ignored so a newer core does not
//! break the client. Some fields are always empty from `partnerit-core` (`status`, `turn`, `keep`, `holders`, the linger
//! fields of `server.status`); the core keeps them in its answers and this crate keeps them optional.

use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Foreground {
    pub pid: u32,
    pub name: String,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default)]
    pub cwd: String,
}

/// A program's own status report. `partnerit-core` does not implement status reports, so this is always absent.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Status {
    pub state: String,
    #[serde(default)]
    pub app: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub msg: Option<String>,
    #[serde(default)]
    pub progress: Option<i64>,
    #[serde(default)]
    pub title: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Terminal {
    /// `t7`: the terminal's address on this core.
    pub address: String,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub cols: u16,
    #[serde(default)]
    pub rows: u16,
    #[serde(default)]
    pub created_ms: u64,
    #[serde(default)]
    pub finished_ms: Option<u64>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub signal: Option<i32>,
    /// Why a finished program ended: `exited`, `killed`, `server_stop`, ...
    #[serde(default)]
    pub reason: Option<String>,
    /// What runs in the terminal right now; `None` once it has finished.
    #[serde(default)]
    pub foreground: Option<Foreground>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    /// Always `exact` from `partnerit-core`.
    #[serde(default)]
    pub screen: String,
    /// `live` or `finished`.
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub status: Option<Status>,
    #[serde(default)]
    pub status_ms: Option<u64>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub turn: u64,
    #[serde(default)]
    pub keep: bool,
}

impl Terminal {
    pub fn is_live(&self) -> bool {
        self.state == "live"
    }
}

/// Parameters of `terminal.run`. The owner label is added by the client.
#[derive(Debug, Clone, Default)]
pub struct RunSpec {
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub labels: BTreeMap<String, String>,
    /// Initial size (columns, rows); the core's default is 200x120.
    pub size: Option<(u16, u16)>,
    /// 1-32 of `a-z 0-9 - _ .`, unique among live terminals.
    pub name: Option<String>,
}

impl RunSpec {
    pub fn argv<I, S>(argv: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        RunSpec { argv: argv.into_iter().map(Into::into).collect(), ..Default::default() }
    }
}

/// Whether `terminal.read` may ask for history lines.
///
/// The core the application bundled before answered a read with `lines > 0` on the alternate screen by "stitching": it
/// scrolled the full-screen program to read it, which moved the user's program (`docs/spikes/terminal-core.md`, section
/// 5d). `partnerit-core` never does that: on the alternate screen it answers with the screen alone and `complete` false.
/// The opt-in stays, so a caller that wants history says it has checked that the main screen is active and does not
/// mistake a screen for history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryPolicy {
    Refuse,
    Allow,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct ReadResult {
    pub text: String,
    pub complete: bool,
    /// `screen` or `history`.
    pub how: String,
    #[serde(default)]
    pub why: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct HolderInfo {
    pub pid: u32,
    #[serde(default)]
    pub instance: String,
    #[serde(default)]
    pub current: bool,
    #[serde(default)]
    pub terminals: u32,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct CoreInfo {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct ServerStatus {
    pub core: CoreInfo,
    pub version: String,
    pub pid: u32,
    pub uptime_ms: u64,
    #[serde(default)]
    pub holders: Vec<HolderInfo>,
    pub live: u32,
    pub finished: u32,
    #[serde(default)]
    pub keeps_running_after_logout: Option<bool>,
    #[serde(default)]
    pub logout_linger_user: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Hello {
    pub generation: u32,
    pub version: String,
    pub core: CoreInfo,
    pub framed: bool,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub features: Vec<String>,
}
