//! The core's configuration: where each setting comes from, and which source wins.
//!
//! Precedence, strongest first: the command line, the environment (`PARTNERIT_CORE_*`), the user's file
//! (`~/.config/partnerit-core/core.toml`), the system file (`/etc/partnerit-core/core.toml`), the default. A system
//! file with `lock = true` makes every setting it sets binding: no other source changes it, and the window shows it as
//! read-only ([`Effective::locked`]). The system file counts only when it is an administrator's: on Unix one that is not
//! root's alone stops the core ([`File::read_owned_by`]), on Windows it is ignored with a warning ([`crate::system_file`],
//! [`Effective::ignored`]).
//!
//! Whose environment counts. Variables are read only by `partnerit-core serve` started directly (by hand, by a unit
//! file's `Environment=`, by a test). A core started on demand (by the window, `stdio`, the front, the RDP worker) is
//! started with a cleared environment, so it is configured by the two files alone and is the same core whoever starts
//! it. `serve` removes the `PARTNERIT_CORE_*` variables from its own environment once it has read them, so no program it
//! starts inherits them.
//!
//! The settings (the name is the key in the files):
//!
//! | name | variable | flag | default |
//! |---|---|---|---|
//! | `ssh` | `PARTNERIT_CORE_SSH` (`0`/`1`) | `--ssh` / `--no-ssh` | on |
//! | `wss` | `PARTNERIT_CORE_WSS` | `--wss` / `--no-wss` | off (never on by default) |
//! | `tls_cert`, `tls_key` | `PARTNERIT_CORE_TLS_CERT`, `PARTNERIT_CORE_TLS_KEY` | `--tls-cert`, `--tls-key` | the core's own authority |
//! | `behind_proxy` | `PARTNERIT_CORE_BEHIND_PROXY` | `--behind-proxy` | off |
//! | `server` | `PARTNERIT_CORE_SERVER` | `--server` | none (standalone) |
//! | `refresh_token` | `PARTNERIT_CORE_REFRESH_TOKEN` | `--refresh-token` | `window` |
//! | `web_local` | `PARTNERIT_CORE_WEB_LOCAL` | `--web-local` / `--no-web-local` | off |
//! | `display` | `PARTNERIT_CORE_DISPLAY` | `--display` / `--no-display` | on |
//! | `data` | `PARTNERIT_CORE_DATA` | `--data-dir` | `~/.local/share/partnerit-core` |
//! | `path` | `PARTNERIT_CORE_PATH` | `--path` | the `PATH` of the account's login shell ([`partnerit_link::login_path`]) |
//!
//! The system file's `[front]` section (`listen`, `group`) is only parsed here; the front listener reads it.
//! The core itself acts on `ssh`, `wss` ([`Switches`]), `server`, `refresh_token`, `display`, `data` and `path`; the other settings are
//! read, checked and shown for the packages that build their features.

use partnerit_link::Transport;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// The system file.
pub const SYSTEM_FILE: &str = "/etc/partnerit-core/core.toml";
/// The user's file, relative to the account's home.
pub const USER_FILE: &str = ".config/partnerit-core/core.toml";
/// Windows: both files, relative to the user's roaming application data (`%APPDATA%`) and to the computer's
/// (`%ProgramData%`).
pub const WINDOWS_FILE: &str = r"PartnerIT\core\core.toml";

/// A setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Ssh,
    Wss,
    TlsCert,
    TlsKey,
    BehindProxy,
    Server,
    RefreshToken,
    WebLocal,
    Display,
    Data,
    Path,
}

impl Key {
    pub const ALL: [Key; 11] = [Key::Ssh, Key::Wss, Key::TlsCert, Key::TlsKey, Key::BehindProxy, Key::Server, Key::RefreshToken, Key::WebLocal, Key::Display, Key::Data, Key::Path];

    /// The key in the configuration files.
    pub fn name(self) -> &'static str {
        match self {
            Key::Ssh => "ssh",
            Key::Wss => "wss",
            Key::TlsCert => "tls_cert",
            Key::TlsKey => "tls_key",
            Key::BehindProxy => "behind_proxy",
            Key::Server => "server",
            Key::RefreshToken => "refresh_token",
            Key::WebLocal => "web_local",
            Key::Display => "display",
            Key::Data => "data",
            Key::Path => "path",
        }
    }

    pub fn variable(self) -> &'static str {
        match self {
            Key::Ssh => "PARTNERIT_CORE_SSH",
            Key::Wss => "PARTNERIT_CORE_WSS",
            Key::TlsCert => "PARTNERIT_CORE_TLS_CERT",
            Key::TlsKey => "PARTNERIT_CORE_TLS_KEY",
            Key::BehindProxy => "PARTNERIT_CORE_BEHIND_PROXY",
            Key::Server => "PARTNERIT_CORE_SERVER",
            Key::RefreshToken => "PARTNERIT_CORE_REFRESH_TOKEN",
            Key::WebLocal => "PARTNERIT_CORE_WEB_LOCAL",
            Key::Display => "PARTNERIT_CORE_DISPLAY",
            Key::Data => "PARTNERIT_CORE_DATA",
            Key::Path => "PARTNERIT_CORE_PATH",
        }
    }

    fn is_switch(self) -> bool {
        matches!(self, Key::Ssh | Key::Wss | Key::BehindProxy | Key::WebLocal | Key::Display)
    }

    /// What the setting takes on the command line: the key and the value of the flag, or `None` when it is not this key's
    /// flag. A switch has `--name` and `--no-name` (`--behind-proxy` only turns it on), a text setting `--flag <value>`.
    fn flag(self, arg: &str) -> Option<FlagKind> {
        let long = match self {
            Key::Data => "--data-dir".to_string(),
            k => format!("--{}", k.name().replace('_', "-")),
        };
        if self.is_switch() {
            if arg == long {
                return Some(FlagKind::On);
            }
            if self != Key::BehindProxy && arg.strip_prefix("--no-") == long.strip_prefix("--") && arg.len() > 5 {
                return Some(FlagKind::Off);
            }
            None
        } else {
            (arg == long).then_some(FlagKind::Text)
        }
    }

    fn default(self) -> Option<Value> {
        match self {
            Key::Ssh | Key::Display => Some(Value::Bool(true)),
            Key::Wss | Key::BehindProxy | Key::WebLocal => Some(Value::Bool(false)),
            _ => None,
        }
    }

    /// Checks and converts the text of an environment variable or a flag.
    fn parse(self, text: &str) -> Result<Value, String> {
        if self.is_switch() {
            return match text {
                "1" => Ok(Value::Bool(true)),
                "0" => Ok(Value::Bool(false)),
                _ => Err("must be 0 or 1".into()),
            };
        }
        self.check(Value::Text(text.to_string()))
    }

    /// Checks a value of the right type for this key.
    fn check(self, v: Value) -> Result<Value, String> {
        match (self, &v) {
            (Key::Data, Value::Text(p)) if !Path::new(p).is_absolute() => Err("must be an absolute path".into()),
            (Key::Server, Value::Text(u)) if !(u.starts_with("https://") || u.starts_with("http://")) => Err("must be an http or https address".into()),
            (Key::RefreshToken, Value::Text(t)) if t != "key-store" && t != "window" => Err("must be key-store or window".into()),
            (Key::Path, Value::Text(t)) if t.contains('\0') => Err("must not contain a NUL character".into()),
            (Key::TlsCert | Key::TlsKey | Key::Server | Key::Data | Key::Path, Value::Text(t)) if t.is_empty() => Err("must not be empty".into()),
            _ => Ok(v),
        }
    }
}

enum FlagKind {
    On,
    Off,
    Text,
}

/// The value of a setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Bool(bool),
    Text(String),
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Bool(b) => write!(f, "{b}"),
            Value::Text(t) => f.write_str(t),
        }
    }
}

/// Where a setting's effective value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    CommandLine,
    Environment,
    UserFile,
    SystemFile,
    /// The system file, with `lock = true`: no other source changes it.
    SystemFileLocked,
    Default,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Source::CommandLine => "command line",
            Source::Environment => "environment",
            Source::UserFile => "user file",
            Source::SystemFile => "system file",
            Source::SystemFileLocked => "system file, locked",
            Source::Default => "default",
        })
    }
}

/// The values one source gives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layer(BTreeMap<Key, Value>);

impl Layer {
    pub fn get(&self, key: Key) -> Option<&Value> {
        self.0.get(&key)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn set(&mut self, key: Key, v: Value) {
        self.0.insert(key, v);
    }

    /// The command-line flags of the settings among `args`: the layer they make, and the arguments that are not a
    /// setting's flag. A flag that needs a value and has none, or has a value that is not valid, is an error.
    pub fn from_flags(args: Vec<String>) -> Result<(Layer, Vec<String>), String> {
        let (mut layer, mut rest) = (Layer::default(), Vec::new());
        let mut it = args.into_iter();
        'args: while let Some(a) = it.next() {
            for key in Key::ALL {
                let Some(kind) = key.flag(&a) else { continue };
                let value = match kind {
                    FlagKind::On => Value::Bool(true),
                    FlagKind::Off => Value::Bool(false),
                    FlagKind::Text => {
                        let text = it.next().ok_or(format!("{a} needs a value"))?;
                        key.parse(&text).map_err(|e| format!("{a}: {e}"))?
                    }
                };
                layer.set(key, value);
                continue 'args;
            }
            rest.push(a);
        }
        Ok((layer, rest))
    }

    /// Refuses a server address given by a flag that the core would not talk to: a person who types it is told at once.
    /// Not for `serve`: its command line is stored (a unit, a start script), so an address there is a configured one,
    /// like those in the environment and the files, and that core starts ([`Effective::insecure_server`]).
    pub fn refuse_insecure_server(&self) -> Result<(), String> {
        match self.get(Key::Server) {
            Some(Value::Text(url)) if !partnerit_auth::server_address_allowed(url) => Err(format!("--server: {HTTPS_NEEDED}")),
            _ => Ok(()),
        }
    }

    /// The settings of the `PARTNERIT_CORE_*` variables `var` returns.
    pub fn from_environment(var: impl Fn(&str) -> Option<String>) -> Result<Layer, String> {
        let mut layer = Layer::default();
        for key in Key::ALL {
            if let Some(text) = var(key.variable()) {
                layer.set(key, key.parse(&text).map_err(|e| format!("{}: {e}", key.variable()))?);
            }
        }
        Ok(layer)
    }
}

/// What is wrong with a server address that starts with http.
const HTTPS_NEEDED: &str = "the server address must start with https:// (http:// is allowed only for localhost, 127.0.0.0/8 and ::1)";

/// What a core that is configured with such an address says.
pub const INSECURE_SERVER: &str = "the server address must start with https:// (http:// is allowed only for localhost, 127.0.0.0/8 and ::1); the core does not talk to the server until the address (`server` in its configuration, PARTNERIT_CORE_SERVER or --server) is changed and the core is started again";

/// The system file's `[front]` section: only parsed here, the front listener reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Front {
    /// The address of the WSS listener (`[::]:7443` when the front is enabled and none is given).
    pub listen: Option<String>,
    /// The group of accounts the front lets through.
    pub group: Option<String>,
}

/// The shape of a configuration file.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileText {
    lock: Option<bool>,
    ssh: Option<bool>,
    wss: Option<bool>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    behind_proxy: Option<bool>,
    server: Option<String>,
    refresh_token: Option<String>,
    web_local: Option<bool>,
    display: Option<bool>,
    data: Option<String>,
    path: Option<String>,
    front: Option<Front>,
}

/// One configuration file, read.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct File {
    pub layer: Layer,
    /// `lock = true` (the system file only).
    pub lock: bool,
    pub front: Option<Front>,
}

impl File {
    /// Reads the text of the file at `path` (named in the errors). `system` says which file it is: `lock` and `[front]`
    /// belong to the system file.
    pub fn parse(text: &str, path: &Path, system: bool) -> Result<File, String> {
        let at = |e: String| format!("{}: {e}", path.display());
        let f: FileText = toml::from_str(text).map_err(|e| at(e.message().to_string()))?;
        if !system && (f.lock.is_some() || f.front.is_some()) {
            return Err(at("lock and [front] are read from the system file only".into()));
        }
        let mut layer = Layer::default();
        let mut put = |key: Key, v: Option<Value>| -> Result<(), String> {
            if let Some(v) = v {
                layer.set(key, key.check(v).map_err(|e| at(format!("{}: {e}", key.name())))?);
            }
            Ok(())
        };
        let text = |t: Option<String>| t.map(Value::Text);
        let flag = |b: Option<bool>| b.map(Value::Bool);
        put(Key::Ssh, flag(f.ssh))?;
        put(Key::Wss, flag(f.wss))?;
        put(Key::TlsCert, text(f.tls_cert))?;
        put(Key::TlsKey, text(f.tls_key))?;
        put(Key::BehindProxy, flag(f.behind_proxy))?;
        put(Key::Server, text(f.server))?;
        put(Key::RefreshToken, text(f.refresh_token))?;
        put(Key::WebLocal, flag(f.web_local))?;
        put(Key::Display, flag(f.display))?;
        put(Key::Data, text(f.data))?;
        put(Key::Path, text(f.path))?;
        Ok(File { layer, lock: f.lock.unwrap_or(false), front: f.front })
    }

    /// Reads the file at `path`; a file that does not exist is empty, one that cannot be read or understood is an error
    /// (a core does not start with a configuration it could not apply).
    pub fn read(path: &Path, system: bool) -> Result<File, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => File::parse(&text, path, system),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(File::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }
}

impl File {
    /// Reads the system file at `path` after checking that `owner` owns it and that neither the group nor others can write
    /// it; a file that fails the check is refused with its name, like one that cannot be read. A file that does not exist
    /// is empty.
    #[cfg(unix)]
    pub fn read_owned_by(path: &Path, owner: u32) -> Result<File, String> {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        let mut file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(File::default()),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        // The checks are on the opened file, so the file cannot be swapped between the check and the read.
        let m = file.metadata().map_err(|e| format!("{}: {e}", path.display()))?;
        if m.uid() != owner {
            return Err(format!("{}: the file is owned by user {}, not by user {owner}; refusing to read it", path.display(), m.uid()));
        }
        if m.mode() & 0o022 != 0 {
            return Err(format!("{}: the file is writable by its group or by others (mode {:o}); refusing to read it", path.display(), m.mode() & 0o777));
        }
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(|e| format!("{}: {e}", path.display()))?;
        File::parse(&text, path, true)
    }
}

/// Where the two files are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    /// `None` when the account has no home to look in.
    pub user: Option<PathBuf>,
    pub system: PathBuf,
}

impl Files {
    /// The places of the account's core: the user's file under the home in the account database, never `$HOME`.
    #[cfg(unix)]
    pub fn account() -> Files {
        Files { user: partnerit_link::start::Account::current().ok().map(|a| a.home.join(USER_FILE)), system: PathBuf::from(SYSTEM_FILE) }
    }

    /// Windows: the user's file in `%APPDATA%` and the system's in `%ProgramData%`, both folders as the system names
    /// them, never the variables. Any account may create files under `%ProgramData%`, and the system file binds every
    /// account's core, so it is used only when the administrators alone own and write it and its two folders
    /// ([`crate::system_file`]).
    #[cfg(windows)]
    pub fn account() -> Files {
        match partnerit_link::start::Account::current() {
            Ok(a) => Files { user: Some(a.app_data.join(WINDOWS_FILE)), system: a.program_data.join(WINDOWS_FILE) },
            Err(_) => Files { user: None, system: PathBuf::from(r"C:\ProgramData").join(WINDOWS_FILE) },
        }
    }
}

/// The effective configuration: every setting with the source it comes from.
#[derive(Debug, Clone)]
pub struct Effective {
    values: BTreeMap<Key, (Option<Value>, Source)>,
    front: Option<Front>,
    /// The values a lock overrode: what the command line, the environment or the user's file said.
    overridden: Vec<(Key, Source)>,
    /// The warning about a system file that is there and was not used.
    ignored: Option<String>,
}

impl File {
    /// The system file from the result of its check, with the warning when it was refused.
    #[cfg(any(windows, test))]
    fn of_checked(checked: crate::system_file::Checked, path: &Path) -> Result<(File, Option<String>), String> {
        use crate::system_file::{warning, Checked};
        Ok(match checked {
            Checked::Absent => (File::default(), None),
            Checked::Trusted(text) => (File::parse(&text, path, true)?, None),
            Checked::Refused(why) => (File::default(), Some(warning(path, &why))),
        })
    }
}

impl Effective {
    /// Resolves the settings from the layers. `environment` is `None` for a core started on demand.
    pub fn resolve(flags: &Layer, environment: Option<&Layer>, user: &File, system: &File) -> Result<Effective, String> {
        let mut values = BTreeMap::new();
        let mut overridden = Vec::new();
        for key in Key::ALL {
            let wanted = [(flags.get(key), Source::CommandLine), (environment.and_then(|e| e.get(key)), Source::Environment), (user.layer.get(key), Source::UserFile)];
            let locked = system.lock.then(|| system.layer.get(key)).flatten();
            let entry = match locked {
                Some(v) => {
                    overridden.extend(wanted.iter().filter(|(w, _)| matches!(w, Some(w) if *w != v)).map(|(_, s)| (key, *s)));
                    (Some(v.clone()), Source::SystemFileLocked)
                }
                None => match wanted.into_iter().find_map(|(v, s)| v.map(|v| (v.clone(), s))).or_else(|| system.layer.get(key).map(|v| (v.clone(), Source::SystemFile))) {
                    Some((v, s)) => (Some(v), s),
                    None => (key.default(), Source::Default),
                },
            };
            values.insert(key, entry);
        }
        let e = Effective { values, front: system.front.clone(), overridden, ignored: None };
        if e.text(Key::RefreshToken).is_some() && e.text(Key::Server).is_none() {
            return Err("refresh_token needs a server".into());
        }
        Ok(e)
    }

    /// Loads the files and resolves. `var` reads the environment of a core started directly; `None` for a core started on
    /// demand.
    pub fn load(files: &Files, flags: &Layer, var: Option<&dyn Fn(&str) -> Option<String>>) -> Result<Effective, String> {
        let user = match &files.user {
            Some(p) => File::read(p, false)?,
            None => File::default(),
        };
        // The system file at its own place must be root's and closed to everyone else, or `lock` could be defeated. A file named
        // with `--system-config` is the caller's own choice (the tests' hook) and is not checked.
        #[cfg(unix)]
        let (system, ignored) = (if files.system == Path::new(SYSTEM_FILE) { File::read_owned_by(&files.system, 0)? } else { File::read(&files.system, true)? }, None);
        // On Windows it must be the administrators' alone, and so must its folders under `%ProgramData%`, `PartnerIT` and `core`.
        #[cfg(windows)]
        let (system, ignored) = if files.system == Files::account().system { File::of_checked(crate::system_file::read(&files.system, 2), &files.system)? } else { (File::read(&files.system, true)?, None) };
        let environment = match var {
            Some(var) => Some(Layer::from_environment(var)?),
            None => None,
        };
        Ok(Effective { ignored, ..Effective::resolve(flags, environment.as_ref(), &user, &system)? })
    }

    /// The warning about a system file that is there and was not used, because someone else than an administrator could
    /// have written it (Windows).
    pub fn ignored(&self) -> Option<&str> {
        self.ignored.as_deref()
    }

    fn flag(&self, key: Key) -> bool {
        matches!(self.values[&key].0, Some(Value::Bool(true)))
    }

    fn text(&self, key: Key) -> Option<&str> {
        match &self.values[&key].0 {
            Some(Value::Text(t)) => Some(t),
            _ => None,
        }
    }

    pub fn source(&self, key: Key) -> Source {
        self.values[&key].1
    }

    pub fn value(&self, key: Key) -> Option<&Value> {
        self.values[&key].0.as_ref()
    }

    /// Whether the system file binds this setting: the window shows it as read-only.
    pub fn locked(&self, key: Key) -> bool {
        self.source(key) == Source::SystemFileLocked
    }

    /// What a lock overrode: the setting and the source that wanted something else.
    pub fn overridden(&self) -> &[(Key, Source)] {
        &self.overridden
    }

    pub fn ssh(&self) -> bool {
        self.flag(Key::Ssh)
    }

    pub fn wss(&self) -> bool {
        self.flag(Key::Wss)
    }

    pub fn behind_proxy(&self) -> bool {
        self.flag(Key::BehindProxy)
    }

    pub fn web_local(&self) -> bool {
        self.flag(Key::WebLocal)
    }

    pub fn display(&self) -> bool {
        self.flag(Key::Display)
    }

    pub fn tls_cert(&self) -> Option<&Path> {
        self.text(Key::TlsCert).map(Path::new)
    }

    pub fn tls_key(&self) -> Option<&Path> {
        self.text(Key::TlsKey).map(Path::new)
    }

    pub fn server(&self) -> Option<&str> {
        self.text(Key::Server)
    }

    /// The warning about a configured server address the core does not talk to: plain http to another computer.
    pub fn insecure_server(&self) -> Option<&'static str> {
        self.server().filter(|s| !partnerit_auth::server_address_allowed(s)).map(|_| INSECURE_SERVER)
    }

    /// `key-store` or `window`; `None` when not set (the server mode then keeps the token in the window).
    pub fn refresh_token(&self) -> Option<&str> {
        self.text(Key::RefreshToken)
    }

    pub fn data(&self) -> Option<&Path> {
        self.text(Key::Data).map(Path::new)
    }

    /// The search path of the programs the core starts, when a setting names it (it then wins over the login shell's).
    pub fn path(&self) -> Option<&str> {
        self.text(Key::Path)
    }

    pub fn front(&self) -> Option<&Front> {
        self.front.as_ref()
    }

    pub fn switches(&self) -> Switches {
        Switches { ssh: self.ssh(), wss: self.wss() }
    }

    /// The effective values and their sources, one setting a line (`partnerit-core config show`).
    pub fn show(&self) -> String {
        let mut out = String::new();
        for key in Key::ALL {
            let value = self.value(key).map(|v| v.to_string()).unwrap_or_else(|| "(not set)".into());
            out.push_str(&format!("{} = {}  [{}]\n", key.name(), value, self.source(key)));
        }
        if let Some(front) = &self.front {
            out.push_str(&format!("front.listen = {}  [system file]\n", front.listen.as_deref().unwrap_or("(not set)")));
            out.push_str(&format!("front.group = {}  [system file]\n", front.group.as_deref().unwrap_or("(not set)")));
        }
        for (key, source) in &self.overridden {
            out.push_str(&format!("# {} from the {source} is ignored: the system file locks it\n", key.name()));
        }
        if let Some(warning) = &self.ignored {
            out.push_str(&format!("# {warning}\n"));
        }
        out
    }
}

/// The transport switches the core enforces: a link over a switched-off transport is refused, with the reason.
/// `local` (the window on this computer) and `rdp` (the worker of a Windows account) have no switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Switches {
    pub ssh: bool,
    pub wss: bool,
}

impl Default for Switches {
    /// SSH on, WSS off: WSS is never on by default.
    fn default() -> Switches {
        Switches { ssh: true, wss: false }
    }
}

impl Switches {
    pub fn allows(&self, transport: Transport) -> bool {
        match transport {
            Transport::Local | Transport::Rdp => true,
            Transport::Ssh => self.ssh,
            Transport::Wss => self.wss,
        }
    }

    /// The code and the reason of the refusal of a link over a switched-off transport.
    pub fn refusal(transport: Transport) -> (&'static str, &'static str) {
        match transport {
            Transport::Wss => ("transport_off", "this core does not accept links over WSS: its WSS switch is off (wss = true in core.toml, or --wss when it is started directly)"),
            Transport::Ssh => ("transport_off", "this core does not accept links over SSH: its SSH switch is off (ssh = true in core.toml, or --ssh when it is started directly)"),
            _ => ("transport_off", "this core does not accept links over this transport"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(text: &str, system: bool) -> File {
        File::parse(text, Path::new("test.toml"), system).unwrap()
    }

    fn flags(args: &[&str]) -> Layer {
        let (l, rest) = Layer::from_flags(args.iter().map(|s| s.to_string()).collect()).unwrap();
        assert!(rest.is_empty(), "{rest:?}");
        l
    }

    fn env(pairs: &[(&str, &str)]) -> Layer {
        let pairs: Vec<(String, String)> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Layer::from_environment(|k| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())).unwrap()
    }

    #[test]
    fn the_defaults_have_ssh_on_and_wss_off() {
        let e = Effective::resolve(&Layer::default(), None, &File::default(), &File::default()).unwrap();
        assert!(e.ssh() && !e.wss() && e.display() && !e.web_local() && !e.behind_proxy());
        assert_eq!((e.server(), e.data(), e.tls_cert()), (None, None, None));
        assert_eq!(e.source(Key::Wss), Source::Default);
        assert_eq!(e.switches(), Switches::default());
        assert!(!Switches::default().allows(Transport::Wss) && Switches::default().allows(Transport::Ssh));
    }

    #[test]
    fn each_source_beats_the_ones_below_it() {
        let (user, system) = (file("wss = true\nserver = \"https://user.example\"\n", false), file("wss = false\nserver = \"https://system.example\"\nssh = false\n", true));
        // The system file alone, then the user's file over it.
        let e = Effective::resolve(&Layer::default(), None, &File::default(), &system).unwrap();
        assert_eq!((e.wss(), e.ssh(), e.server()), (false, false, Some("https://system.example")));
        assert_eq!((e.source(Key::Ssh), e.source(Key::Server)), (Source::SystemFile, Source::SystemFile));
        let e = Effective::resolve(&Layer::default(), None, &user, &system).unwrap();
        assert_eq!((e.wss(), e.server(), e.source(Key::Wss), e.source(Key::Server)), (true, Some("https://user.example"), Source::UserFile, Source::UserFile));
        // The environment over the files.
        let vars = env(&[("PARTNERIT_CORE_WSS", "0"), ("PARTNERIT_CORE_SERVER", "https://env.example")]);
        let e = Effective::resolve(&Layer::default(), Some(&vars), &user, &system).unwrap();
        assert_eq!((e.wss(), e.server(), e.source(Key::Wss)), (false, Some("https://env.example"), Source::Environment));
        // The command line over everything.
        let f = flags(&["--wss", "--server", "https://flag.example"]);
        let e = Effective::resolve(&f, Some(&vars), &user, &system).unwrap();
        assert_eq!((e.wss(), e.server(), e.source(Key::Wss), e.source(Key::Server)), (true, Some("https://flag.example"), Source::CommandLine, Source::CommandLine));
    }

    #[test]
    fn a_configured_http_server_is_kept_with_a_warning() {
        let e = |server: &str| Effective::resolve(&Layer::default(), None, &file(&format!("server = {server:?}\n"), false), &File::default()).unwrap();
        let old = e("http://login.example.test:3000");
        assert_eq!(old.server(), Some("http://login.example.test:3000"), "the core starts in the server mode, on its data");
        assert!(old.insecure_server().unwrap().contains("https://"));
        let vars = env(&[("PARTNERIT_CORE_SERVER", "http://login.example.test")]);
        assert!(Effective::resolve(&Layer::default(), Some(&vars), &File::default(), &File::default()).unwrap().insecure_server().is_some());
        for good in ["https://login.example.test", "http://localhost:3000", "http://[::1]:3000"] {
            assert_eq!(e(good).insecure_server(), None, "{good}");
        }
        assert_eq!(Effective::resolve(&Layer::default(), None, &File::default(), &File::default()).unwrap().insecure_server(), None);
    }

    // Unix absolute paths (`/d`, `/`); the settings' parsing is the same on Windows.
    #[cfg(unix)]
    #[test]
    fn a_core_started_on_demand_ignores_the_environment() {
        // The caller passes no environment for it: the files alone decide.
        let user = file("data = \"/configured\"\n", false);
        let e = Effective::resolve(&Layer::default(), None, &user, &File::default()).unwrap();
        assert_eq!(e.data(), Some(Path::new("/configured")));
    }

    #[test]
    fn a_locked_system_setting_cannot_be_changed_by_anything_else() {
        let system = file("lock = true\nwss = false\nserver = \"https://locked.example\"\n", true);
        let user = file("wss = true\nssh = false\nserver = \"https://user.example\"\n", false);
        let vars = env(&[("PARTNERIT_CORE_WSS", "1")]);
        let f = flags(&["--wss", "--server", "https://flag.example"]);
        let e = Effective::resolve(&f, Some(&vars), &user, &system).unwrap();
        assert!(!e.wss());
        assert_eq!(e.server(), Some("https://locked.example"));
        assert!(e.locked(Key::Wss) && e.locked(Key::Server));
        // What the lock does not set stays open to the other sources.
        assert!(!e.ssh() && !e.locked(Key::Ssh) && e.source(Key::Ssh) == Source::UserFile);
        assert!(e.overridden().contains(&(Key::Wss, Source::CommandLine)));
        assert!(e.overridden().contains(&(Key::Wss, Source::Environment)));
        assert!(e.overridden().contains(&(Key::Wss, Source::UserFile)));
        assert!(e.show().contains("wss = false  [system file, locked]"));
        // Without `lock = true` the system file is only the weakest source.
        let open = file("wss = false\n", true);
        assert!(Effective::resolve(&Layer::default(), None, &user, &open).unwrap().wss());
    }

    // Unix absolute paths (`/d`, `/`); the settings' parsing is the same on Windows.
    #[cfg(unix)]
    #[test]
    fn the_flags_of_the_settings_are_read_and_the_rest_is_handed_back() {
        let (l, rest) = Layer::from_flags(["--no-ssh", "--wss", "--no-display", "--data-dir", "/d", "--verbose", "--tls-cert", "/c"].map(String::from).to_vec()).unwrap();
        assert_eq!(rest, ["--verbose"]);
        assert_eq!(l.get(Key::Ssh), Some(&Value::Bool(false)));
        assert_eq!(l.get(Key::Wss), Some(&Value::Bool(true)));
        assert_eq!(l.get(Key::Display), Some(&Value::Bool(false)));
        assert_eq!(l.get(Key::Data), Some(&Value::Text("/d".into())));
        assert_eq!(l.get(Key::TlsCert), Some(&Value::Text("/c".into())));
        assert!(Layer::from_flags(vec!["--server".into()]).is_err());
        assert!(Layer::from_flags(vec!["--server".into(), "ftp://x".into()]).is_err());
        let e = flags(&["--server", "http://10.0.5.7:3000"]).refuse_insecure_server().unwrap_err();
        assert!(e.starts_with("--server: ") && e.contains("https://"), "{e}");
        assert!(flags(&["--server", "http://127.0.0.1:3000"]).refuse_insecure_server().is_ok());
        assert!(flags(&["--wss"]).refuse_insecure_server().is_ok());
        assert!(Layer::from_flags(vec!["--data-dir".into(), "relative".into()]).is_err());
        assert!(Layer::from_flags(vec!["--refresh-token".into(), "elsewhere".into()]).is_err());
        // `--no-` alone is not a flag.
        assert_eq!(Layer::from_flags(vec!["--no-".into()]).unwrap().1, ["--no-"]);
    }

    #[test]
    fn the_path_setting_comes_from_every_source_and_the_lock_binds_it() {
        let none = Effective::resolve(&Layer::default(), None, &File::default(), &File::default()).unwrap();
        assert_eq!((none.path(), none.source(Key::Path)), (None, Source::Default));
        let (user, system) = (file("path = \"/user/bin\"\n", false), file("path = \"/system/bin\"\n", true));
        assert_eq!(Effective::resolve(&Layer::default(), None, &user, &system).unwrap().path(), Some("/user/bin"));
        let vars = env(&[("PARTNERIT_CORE_PATH", "/env/bin")]);
        assert_eq!(Effective::resolve(&Layer::default(), Some(&vars), &user, &system).unwrap().path(), Some("/env/bin"));
        let f = flags(&["--path", "/flag/bin:/usr/bin"]);
        let e = Effective::resolve(&f, Some(&vars), &user, &system).unwrap();
        assert_eq!((e.path(), e.source(Key::Path)), (Some("/flag/bin:/usr/bin"), Source::CommandLine));
        let locked = file("lock = true\npath = \"/locked/bin\"\n", true);
        let e = Effective::resolve(&f, Some(&vars), &user, &locked).unwrap();
        assert_eq!((e.path(), e.locked(Key::Path)), (Some("/locked/bin"), true));
        assert!(e.show().contains("path = /locked/bin  [system file, locked]"));
        assert!(Layer::from_flags(vec!["--path".into()]).is_err());
        assert!(Layer::from_flags(vec!["--path".into(), String::new()]).is_err());
        assert!(File::parse("path = \"\"\n", Path::new("core.toml"), false).is_err());
    }

    #[test]
    fn a_variable_is_0_or_1() {
        assert!(Layer::from_environment(|k| (k == "PARTNERIT_CORE_WSS").then(|| "yes".to_string())).is_err());
        assert!(Layer::from_environment(|k| (k == "PARTNERIT_CORE_DATA").then(|| "relative".to_string())).is_err());
        assert_eq!(env(&[("PARTNERIT_CORE_SSH", "0")]).get(Key::Ssh), Some(&Value::Bool(false)));
    }

    // Unix absolute paths (`/d`, `/`); the settings' parsing is the same on Windows.
    #[cfg(unix)]
    #[test]
    fn the_files_are_checked() {
        let at = Path::new("core.toml");
        assert!(File::parse("wss = \"yes\"\n", at, false).is_err());
        assert!(File::parse("typo = true\n", at, false).is_err());
        assert!(File::parse("data = \"relative\"\n", at, false).is_err());
        assert!(File::parse("lock = true\n", at, false).is_err(), "the user's file cannot lock");
        assert!(File::parse("[front]\nlisten = \"[::]:7443\"\n", at, false).is_err());
        let f = File::parse("lock = true\n[front]\nlisten = \"[::]:7443\"\ngroup = \"partnerit\"\n", at, true).unwrap();
        assert!(f.lock);
        assert_eq!(f.front, Some(Front { listen: Some("[::]:7443".into()), group: Some("partnerit".into()) }));
        let e = File::parse("wss = \"yes\"\n", at, false).unwrap_err();
        assert!(e.starts_with("core.toml: "), "{e}");
        // A file that is not there is empty; one that is not text is an error.
        assert_eq!(File::read(Path::new("/nonexistent/core.toml"), false).unwrap(), File::default());
        assert!(File::read(Path::new("/"), false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_system_file_must_belong_to_the_expected_owner_and_be_closed_to_others() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("core.toml");
        std::fs::write(&path, "lock = true\n").unwrap();
        let me = unsafe { libc::geteuid() };
        let set = |mode| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        set(0o644);
        assert!(File::read_owned_by(&path, me).unwrap().lock);
        let wrong_owner = File::read_owned_by(&path, me + 1).unwrap_err();
        assert!(wrong_owner.starts_with(&path.display().to_string()) && wrong_owner.contains("owned by"), "{wrong_owner}");
        for mode in [0o664, 0o646, 0o666] {
            set(mode);
            let e = File::read_owned_by(&path, me).unwrap_err();
            assert!(e.starts_with(&path.display().to_string()) && e.contains("writable"), "{e}");
        }
        assert_eq!(File::read_owned_by(&dir.path().join("none.toml"), me).unwrap(), File::default());
    }

    /// Windows: a system file that is not the administrators' alone sets and locks nothing, and `config show` says so.
    #[test]
    fn a_system_file_that_fails_the_windows_check_is_ignored_with_a_warning() {
        use crate::system_file::Checked;
        let path = Path::new("core.toml");
        let user = file("server = \"https://mine.example\"\n", false);
        let text = "lock = true\nserver = \"https://other.example\"\n";
        let effective = |checked| {
            let (system, ignored) = File::of_checked(checked, path)?;
            Ok::<_, String>(Effective { ignored, ..Effective::resolve(&flags(&[]), None, &user, &system)? })
        };
        let trusted = effective(Checked::Trusted(text.into())).unwrap();
        assert!(trusted.locked(Key::Server) && trusted.ignored().is_none());
        let refused = effective(Checked::Refused("it is owned by S-1-5-21-1".into())).unwrap();
        assert_eq!((refused.server(), refused.locked(Key::Server)), (Some("https://mine.example"), false));
        assert!(refused.ignored().unwrap().contains("is ignored: it is owned by S-1-5-21-1"));
        assert!(refused.show().contains("# the system file core.toml is ignored: "), "{}", refused.show());
        assert!(effective(Checked::Absent).unwrap().ignored().is_none());
        assert!(effective(Checked::Trusted("wss = 1".into())).is_err(), "an administrator's file with an error is an error, as on Unix");
    }

    #[test]
    fn a_refresh_token_place_needs_a_server() {
        assert!(Effective::resolve(&flags(&["--refresh-token", "window"]), None, &File::default(), &File::default()).is_err());
        let e = Effective::resolve(&flags(&["--refresh-token", "key-store", "--server", "https://s.example"]), None, &File::default(), &File::default()).unwrap();
        assert_eq!(e.refresh_token(), Some("key-store"));
    }

    #[test]
    fn show_names_every_setting_and_its_source() {
        let user = file("wss = true\n", false);
        let system = file("[front]\ngroup = \"ops\"\n", true);
        let text = Effective::resolve(&flags(&["--no-ssh"]), None, &user, &system).unwrap().show();
        for want in ["ssh = false  [command line]", "wss = true  [user file]", "display = true  [default]", "server = (not set)  [default]", "front.group = ops  [system file]"] {
            assert!(text.contains(want), "{want} in\n{text}");
        }
        for key in Key::ALL {
            assert!(text.contains(&format!("{} = ", key.name())), "{}", key.name());
        }
    }

    #[test]
    fn a_link_over_a_switched_off_transport_is_not_allowed() {
        let on = Switches { ssh: true, wss: true };
        let off = Switches { ssh: false, wss: false };
        for t in [Transport::Ssh, Transport::Wss] {
            assert!(on.allows(t) && !off.allows(t));
        }
        for t in [Transport::Local, Transport::Rdp] {
            assert!(off.allows(t));
        }
        assert!(Switches::refusal(Transport::Wss).1.contains("WSS switch is off"));
    }
}
