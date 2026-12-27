//! The handshake that opens every link (`PROTOCOL.md`, section 2): the accepting side's statement of the transport,
//! the window's hello, the core's nonce and instance id, the window key's signature over them and the transport's
//! binding value, and the core's welcome. The core's end of a link exists only after the window's key was proved ([`Verified::open`]), so no
//! call or stream of a window is acted on before its key has been proved. A window whose key the core does not accept
//! yet may pair in the same handshake by proving a pairing code ([`pair`], [`crate::pairing`]).

use crate::conn::{Log, Options};
use crate::core::{CoreEnd, Requests};
use crate::frame::{self, DATA, HEADER_LEN};
use crate::key::{self, WindowKey, WindowKeyPair};
use crate::pairing::{self, CodeCheck, CodeFile, PairingCode, ProofInput, Role};
use crate::msg::SecretIn;
use crate::window::{Questions, WindowEnd};
use partnerit_credentials::Secret;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::time::timeout;
use zeroize::Zeroizing;

/// The version of PartnerIT this crate belongs to. Both ends send it in the handshake and show it; it does not decide
/// whether a link opens (the protocol does: [`PROTOCOL`]).
///
/// A release build stamps the release version through the environment variable `PARTNERIT_VERSION` (scripts/release.sh sets
/// it for every build, without the leading `v`); any other build reports the crate's own version. The window and the core
/// both read it here (the core through `partnerit-pty`'s `VERSION`, which uses the same rule). rustc tracks the variable,
/// so cargo rebuilds when it changes.
pub const VERSION: &str = match option_env!("PARTNERIT_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

/// Which build of [`VERSION`] this is: the commit, from the environment variable `PARTNERIT_BUILD` of scripts/release.sh
/// (`-dirty-<hash>` behind it for a build of a changed tree). `None` in any other build.
pub const BUILD: Option<&str> = match option_env!("PARTNERIT_BUILD") {
    Some(b) if !b.is_empty() => Some(b),
    _ => None,
};

/// The window–core link protocol this build speaks (owner's decision, 2026-12-21: a window and a core link when their
/// protocols are compatible, whatever their program versions; job-q38c). Both ends send it in the handshake with
/// [`MIN_PROTOCOL`], and a link opens when [`Protocols::compatible`] holds.
///
/// **Bump it only on an incompatible change**: a message, field or rule of the link (`PROTOCOL.md`) that the other end's
/// current build would misread or refuse, or a command whose arguments or answer change meaning. A new command, a new
/// optional field, or a new event is compatible: the other end ignores what it does not know, and the window learns what
/// a core supports from its capabilities ([`CoreInfo::capabilities`]), so it needs no bump. When you bump it and do not
/// keep the code for the old protocol, raise [`MIN_PROTOCOL`] to the same number.
///
/// 1: v0.2.10, the first release with protocol numbers. A core or window before it sends none and is protocol 0.
pub const PROTOCOL: u32 = 1;
/// The oldest protocol this build still speaks; see [`PROTOCOL`].
pub const MIN_PROTOCOL: u32 = 1;
// Protocol 0 stands for the builds before protocol numbers, which no build accepts.
const _: () = assert!(MIN_PROTOCOL >= 1 && MIN_PROTOCOL <= PROTOCOL);

/// The protocols one end speaks: its current one and the oldest it still accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Protocols {
    pub current: u32,
    pub oldest: u32,
}

impl Protocols {
    /// This build's.
    pub const OURS: Protocols = Protocols { current: PROTOCOL, oldest: MIN_PROTOCOL };
    /// An end that sent no protocol: a build before v0.2.10, which links only with its own version.
    pub const BEFORE: Protocols = Protocols { current: 0, oldest: 0 };

    /// The protocol two ends speak when they link: the older of their current ones, which both must still accept.
    pub fn compatible(self, other: Protocols) -> bool {
        self.current.min(other.current) >= self.oldest.max(other.oldest)
    }

    /// Of two incompatible ends, the one that is too old for the other: `self` when its current protocol is below the
    /// oldest the other accepts. Exactly one of the two is (both at once would need each current one below the other).
    pub fn too_old_for(self, other: Protocols) -> bool {
        self.current < other.oldest
    }
}

/// Which end of a link the person updates when their protocols are not compatible.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Core,
    Window,
}

impl Side {
    pub fn as_str(self) -> &'static str {
        match self {
            Side::Core => "core",
            Side::Window => "window",
        }
    }

    /// The end to update for an incompatible pair.
    pub fn to_update(core: Protocols, window: Protocols) -> Side {
        if core.too_old_for(window) {
            Side::Core
        } else {
            Side::Window
        }
    }
}

/// The most capabilities a window takes from a welcome (each one a label, [`MAX_LABEL`] bytes at most).
pub const MAX_CAPABILITIES: usize = 1024;
/// The longest handshake message either end accepts, in bytes of payload. A longer one ends the handshake before it is
/// read, so an unauthenticated peer cannot make the core allocate the link's 16 MiB frame limit.
pub const MAX_HANDSHAKE_MESSAGE: usize = 64 * 1024;
/// How long the core gives a window from the connection to a checked signature, by default.
pub const CORE_TIME_LIMIT: Duration = Duration::from_secs(10);
/// How long a window waits for the core's welcome, by default (the accepting side may have to start the core first).
pub const WINDOW_TIME_LIMIT: Duration = Duration::from_secs(30);

/// What the window signs: this context, then the window's public key, the nonce, the core's instance id and the
/// transport's binding value, each preceded by its length (u32 little-endian). The public key is included so a
/// signature names the key it was made for; the context keeps the signature from meaning anything outside this step.
const PROOF_CONTEXT: &[u8] = b"PartnerIT link: window key proof\0";
/// The context of a signature that names what it is meant for ([`Meant`]).
const MEANT_CONTEXT: &[u8] = b"PartnerIT link: window key proof for one use\0";
/// The last bytes of the nonce of a core that knows [`Meant`]; the other 24 are random. An addition within protocol 1
/// that nobody between the ends can take away: a window that finds the mark signs only the new message, and the mark is
/// part of the nonce, so a challenge without it (or with it, from a core that has none) is another nonce, whose
/// signature the core refuses. A window that does not know the mark signs the old message, which a core still accepts.
const MEANT_MARK: [u8; 8] = *b"meantfor";
/// How long a refusal may take to write before the connection is dropped without it.
const REFUSAL_WRITE_LIMIT: Duration = Duration::from_secs(1);
const MAX_LABEL: usize = 128;

/// How the window reached the core. The accepting side states it ([`state_transport`]) or the core knows it because it
/// accepted the connection itself; the window never chooses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Local,
    Ssh,
    Wss,
    Rdp,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Local => "local",
            Transport::Ssh => "ssh",
            Transport::Wss => "wss",
            Transport::Rdp => "rdp",
        }
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a handshake did not open a link. [`HandshakeError::code`] is the stable code a refusal carries on the wire.
#[derive(Debug)]
pub enum HandshakeError {
    /// The stream failed or ended during the handshake.
    Io(io::Error),
    /// The handshake took longer than its time limit.
    Timeout,
    /// A message did not have the expected shape (the text names the step, never the input).
    Malformed(&'static str),
    /// The two ends speak link protocols that are not compatible ([`Protocols::compatible`]): `core` and `window` are
    /// their versions of PartnerIT, `core_protocol` and `window_protocol` their current protocols (0: a build before
    /// protocol numbers), `update` the end that is too old. The code stays `version_mismatch`: the builds before
    /// v0.2.10 send and understand it, so a refusal either way still tells the person which versions met.
    VersionMismatch { core: String, window: String, core_protocol: u32, window_protocol: u32, update: Side },
    /// The signature does not check against the window's key, nonce, instance id and binding value.
    BadSignature,
    /// The signature checks, but the core does not accept the window's key.
    KeyNotAccepted,
    /// Too many failed or open handshakes from this source; try again later.
    TooManyAttempts,
    /// The transport was stated on the stream where only the core may know it (`wss`, `rdp`).
    TransportRefused,
    /// The window tried to pair, and its proof of the code does not check (the attempt is counted against the code).
    WrongPairingCode,
    /// The window tried to pair, and the core has no valid code (none issued, expired, spent, or this core does not
    /// pair on this transport).
    NoPairingCode,
    /// The core could not read or write its pairing code.
    PairingUnavailable,
    /// The window's side of a pairing: the core's proof of the code does not check, so the core is not the one the
    /// code came from.
    BadPairingProof,
    /// The window's side of WSS: the core's certificate is not of the authority this window pinned for it, or a pairing
    /// core's certificate does not verify against the authority it sent.
    UntrustedCertificate,
    /// The core refused the link: a refusal received by the window, or one the core's program gave
    /// ([`Verified::refuse`]).
    Refused { code: String, message: String },
}

impl HandshakeError {
    pub fn code(&self) -> &str {
        match self {
            HandshakeError::Io(_) => "link_lost",
            HandshakeError::Timeout => "handshake_timeout",
            HandshakeError::Malformed(_) => "malformed_handshake",
            HandshakeError::VersionMismatch { .. } => "version_mismatch",
            HandshakeError::BadSignature => "bad_signature",
            HandshakeError::KeyNotAccepted => "window_key_not_accepted",
            HandshakeError::TooManyAttempts => "too_many_attempts",
            HandshakeError::TransportRefused => "transport_refused",
            HandshakeError::WrongPairingCode => "wrong_pairing_code",
            HandshakeError::NoPairingCode => "no_pairing_code",
            HandshakeError::PairingUnavailable => "pairing_unavailable",
            HandshakeError::BadPairingProof => "bad_pairing_proof",
            HandshakeError::UntrustedCertificate => "untrusted_certificate",
            HandshakeError::Refused { code, .. } => code,
        }
    }

    fn message(&self) -> String {
        match self {
            HandshakeError::Io(e) => format!("the link ended during the handshake: {}", e.kind()),
            HandshakeError::Timeout => "the handshake took too long".into(),
            HandshakeError::Malformed(what) => format!("malformed handshake: {what}"),
            HandshakeError::VersionMismatch { core, window, core_protocol, window_protocol, update } => format!(
                "the core is PartnerIT {core} and the window is PartnerIT {window}; their link protocols ({core_protocol} and {window_protocol}) are not compatible: update the {}",
                update.as_str()
            ),
            HandshakeError::BadSignature => "the window key's signature does not check".into(),
            HandshakeError::KeyNotAccepted => "this core does not accept the window's key; pair the window first".into(),
            HandshakeError::TooManyAttempts => "too many handshakes; try again later".into(),
            HandshakeError::TransportRefused => "the transport cannot be stated on the stream".into(),
            HandshakeError::WrongPairingCode => "the pairing code is wrong".into(),
            HandshakeError::NoPairingCode => "this core has no valid pairing code; run `partnerit-core pair` on the core's computer".into(),
            HandshakeError::PairingUnavailable => "the core could not read its pairing code".into(),
            HandshakeError::BadPairingProof => "the core's proof of the pairing code does not check".into(),
            HandshakeError::UntrustedCertificate => "the core's certificate is not of the authority this window trusts for it".into(),
            HandshakeError::Refused { message, .. } => message.clone(),
        }
    }
}

/// The core's version named in the detail of a `version_mismatch` (the text of [`HandshakeError`], which the window keeps
/// in the link's state), for the window's status bar (job-q59c). Kept next to the message it reads.
pub fn mismatch_core_version(detail: &str) -> Option<&str> {
    let v = detail.split_once("the core is PartnerIT ")?.1.split_once(" and the window is PartnerIT ")?.0;
    (!v.is_empty() && v.len() <= 40 && v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))).then_some(v)
}

/// The end to update named in the detail of a `version_mismatch` (the text of [`HandshakeError`]).
pub fn mismatch_update(detail: &str) -> Option<Side> {
    match detail.rsplit_once(": update the ")?.1 {
        "core" => Some(Side::Core),
        "window" => Some(Side::Window),
        _ => None,
    }
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl std::error::Error for HandshakeError {}

fn io_error(e: io::Error) -> HandshakeError {
    HandshakeError::Io(e)
}

/// A request to resume a window session: its id and the resume token the core gave with the last welcome.
#[derive(Debug, Clone)]
pub struct Resume {
    pub session: String,
    pub token: Secret,
}

/// The core's facts as the welcome states them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreInfo {
    pub instance: String,
    pub host: String,
    pub account: String,
    /// The core's version of PartnerIT: shown, never compared (a window links a core of another version whose
    /// protocol is compatible).
    pub version: String,
    /// The core's current protocol and the oldest it accepts ([`PROTOCOL`], [`MIN_PROTOCOL`]); 0 from a core before
    /// protocol numbers.
    #[serde(default)]
    pub protocol: u32,
    #[serde(default)]
    pub min_protocol: u32,
    /// What the core can do: the name of every command, request and stream it serves (`ui.call` commands such as
    /// `issues_list`, the core's own `core_*` commands, `auth.*`, and the link's methods `terminal.attach`,
    /// `view.open`, `files.put`, `files.get`, `relay.open`). A newer window marks a feature whose command an older core
    /// lacks as unavailable ("update the core") instead of calling it; `unknown_command` stays the answer when it
    /// calls anyway. A name for a feature that is not a command may be added the same way.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Which build of `version` the core is ([`BUILD`]); absent from a core whose build was not stamped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
}

impl CoreInfo {
    /// Whether the core is another build of this window's version (job-6flo): the versions agree and commands may still
    /// be missing on one side. It is said, never refused. A core that names no build, as every release before the
    /// stamp, is never another one; a window without a stamp is another build than a core with one.
    pub fn other_build(&self) -> bool {
        other_build(VERSION, BUILD, &self.version, self.build.as_deref())
    }

    pub fn protocols(&self) -> Protocols {
        Protocols { current: self.protocol, oldest: self.min_protocol }
    }

    /// Whether the core named `capability` in its welcome.
    pub fn supports(&self, capability: &str) -> bool {
        self.capabilities.iter().any(|c| c == capability)
    }
}

fn other_build(version: &str, build: Option<&str>, core_version: &str, core_build: Option<&str>) -> bool {
    version == core_version && core_build.is_some_and(|c| build != Some(c))
}

// ---------------------------------------------------------------------------------------------------------------------
// Messages on the wire. Each is one DATA frame on channel 0 with a JSON object whose `type` names it.

#[derive(Deserialize)]
struct TypeIn {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Serialize, Deserialize)]
struct StatementMsg {
    #[serde(rename = "type")]
    kind: String,
    transport: Transport,
    /// The X11 forwarding values `partnerit-core stdio` found (`DISPLAY`, `XAUTHORITY`); only an SSH statement has them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    x11: Option<BTreeMap<String, String>>,
}

/// The part of a hello the core reads first, on its own: whatever shape the rest of an older or newer window's hello
/// has, it is told about the protocols rather than that its hello is malformed. A hello without a protocol is from a
/// window before v0.2.10 ([`Protocols::BEFORE`]).
#[derive(Deserialize)]
struct VersionIn {
    version: String,
    #[serde(default)]
    protocol: u32,
    #[serde(default)]
    min_protocol: u32,
}

#[derive(Deserialize)]
struct HelloIn {
    window: WindowIn,
    /// The compressions the window offers (`zstd`).
    #[serde(default)]
    compression: Vec<String>,
    #[serde(default)]
    resume: Option<ResumeIn>,
    #[serde(default)]
    desktop: Option<Box<RawValue>>,
    #[serde(default)]
    pair: Option<PairIn>,
}

/// The hello's request to pair: the window's own nonce, so the core's proof of the code is fresh for the window too.
#[derive(Deserialize)]
struct PairIn {
    nonce: String,
}

#[derive(Serialize)]
struct PairOut {
    nonce: String,
}

#[derive(Deserialize)]
struct WindowIn {
    id: String,
    key: String,
}

#[derive(Deserialize)]
struct ResumeIn {
    session: String,
    token: SecretIn,
}

#[derive(Serialize)]
struct HelloOut<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    version: &'static str,
    protocol: u32,
    min_protocol: u32,
    window: WindowOut<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resume: Option<ResumeOut<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    desktop: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pair: Option<PairOut>,
    #[serde(skip_serializing_if = "<[&str]>::is_empty")]
    compression: &'a [&'a str],
}

#[derive(Serialize)]
struct WindowOut<'a> {
    id: &'a str,
    key: String,
}

#[derive(Serialize)]
struct ResumeOut<'a> {
    session: &'a str,
    #[serde(serialize_with = "expose")]
    token: &'a Secret,
}

#[derive(Serialize, Deserialize)]
struct ChallengeMsg {
    #[serde(rename = "type")]
    kind: String,
    nonce: String,
    instance: String,
}

#[derive(Serialize, Deserialize)]
struct ProofMsg {
    #[serde(rename = "type")]
    kind: String,
    signature: String,
    /// The window's proof of the pairing code, when its hello asked to pair.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pairing_proof: Option<String>,
    /// What the window was shown on a pairing behind a proxy ([`Shown`]); the signature covers it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shown: Option<ShownMsg>,
}

/// [`Shown`] on the wire.
#[derive(Serialize, Deserialize)]
struct ShownMsg {
    name: String,
    /// The certificates (DER, URL-safe base64), the server's own first.
    chain: Vec<String>,
}

/// The core's side of a pairing, sent before the welcome once the key is added.
#[derive(Serialize, Deserialize)]
struct PairedMsg {
    #[serde(rename = "type")]
    kind: String,
    /// The core's proof of the pairing code.
    proof: String,
    /// On WSS, the certificate (DER) of the authority the window pins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authority: Option<String>,
    /// The core's proof of the code over `proof`'s input and that authority ([`pairing::prove_authority`]). `proof` does
    /// not cover the authority (the windows before v0.3.0 check it as it is). A window needs this one behind a proxy;
    /// elsewhere the exporter value in `proof` ties the whole TLS connection, and the authority with it, to the code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authority_proof: Option<String>,
}

/// A pairing or a revocation of a window key on a core, as the welcome lists them for the windows that did not see
/// them yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyChange {
    /// `window_key_paired` or `window_key_revoked`: the kind of its audit record.
    pub event: String,
    /// The window key, in its text form.
    pub key: String,
    /// When, in Unix seconds.
    pub at: u64,
    /// The window id the pairing window gave.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    /// The key's label in `authorized_windows`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The transport of the pairing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<Transport>,
    /// Who made the change: `pairing` (a window paired), `confirmed` (a window paired and the attached window
    /// confirmed it), `command` (`partnerit-core windows revoke`), `link` (the core).
    pub by: String,
}

/// The most key changes one welcome lists (the newest); a welcome must stay under [`MAX_HANDSHAKE_MESSAGE`].
pub const MAX_KEY_CHANGES: usize = 50;

#[derive(Serialize)]
struct WelcomeOut<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    core: &'a CoreInfo,
    transport: Transport,
    window_session: &'a str,
    #[serde(serialize_with = "expose")]
    resume_token: &'a Secret,
    generation: u64,
    outlives_logout: bool,
    interactive_session: bool,
    transports: &'a [Transport],
    #[serde(skip_serializing_if = "<[KeyChange]>::is_empty")]
    key_changes: &'a [KeyChange],
    #[serde(skip_serializing_if = "Option::is_none")]
    compression: Option<&'static str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    x11: bool,
}

#[derive(Deserialize)]
struct WelcomeIn {
    core: CoreInfo,
    transport: Transport,
    window_session: String,
    resume_token: SecretIn,
    generation: u64,
    outlives_logout: bool,
    interactive_session: bool,
    transports: Vec<Transport>,
    #[serde(default)]
    key_changes: Vec<KeyChange>,
    #[serde(default)]
    compression: Option<String>,
    #[serde(default)]
    x11: bool,
}

#[derive(Serialize, Deserialize)]
struct RefusedMsg {
    #[serde(rename = "type")]
    kind: String,
    code: String,
    message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    versions: Option<Versions>,
}

/// The versions and protocols of a `version_mismatch` refusal. A core before v0.2.10 sends the versions only: it is
/// protocol 0, and the core is the end to update.
#[derive(Serialize, Deserialize)]
struct Versions {
    core: String,
    window: String,
    #[serde(default)]
    core_protocol: u32,
    #[serde(default)]
    window_protocol: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    update: Option<Side>,
}

fn expose<S: Serializer>(v: &&Secret, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v.expose())
}

/// An `io::Write` into a buffer reserved in advance that refuses to grow it: a grown buffer would leave a copy of a
/// token in the freed allocation.
struct Bounded<'a>(&'a mut Vec<u8>);

impl io::Write for Bounded<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0.len() + buf.len() > self.0.capacity() {
            return Err(io::Error::other("handshake message too long"));
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes one handshake message as a DATA frame on channel 0. The frame is built in a buffer that never grows and is
/// zeroed after writing, since a hello and a welcome carry resume tokens.
pub(crate) async fn write_message<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, msg: &T) -> Result<(), HandshakeError> {
    write_frame(w, &message_frame(msg)?).await
}

fn message_frame<T: Serialize>(msg: &T) -> Result<Zeroizing<Vec<u8>>, HandshakeError> {
    let mut buf = Zeroizing::new(frame::header_in_place(0, DATA, MAX_HANDSHAKE_MESSAGE));
    serde_json::to_writer(Bounded(&mut buf), msg).map_err(|_| HandshakeError::Malformed("an outgoing handshake message is too long"))?;
    frame::finish_in_place(&mut buf);
    Ok(buf)
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &[u8]) -> Result<(), HandshakeError> {
    w.write_all(frame).await.map_err(io_error)?;
    w.flush().await.map_err(io_error)
}

/// Reads one handshake message: exactly one frame, read straight from the stream with no buffering layer, so the bytes
/// after it stay in the stream for the link. Its payload is zeroed when dropped.
pub(crate) async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> Result<Zeroizing<Vec<u8>>, HandshakeError> {
    let mut h = [0u8; HEADER_LEN];
    r.read_exact(&mut h).await.map_err(io_error)?;
    let channel = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
    let len = u32::from_le_bytes([h[5], h[6], h[7], h[8]]) as usize;
    if channel != 0 || h[4] != DATA {
        return Err(HandshakeError::Malformed("a handshake message is one DATA frame on channel 0"));
    }
    if len > MAX_HANDSHAKE_MESSAGE {
        return Err(HandshakeError::Malformed("a handshake message is too long"));
    }
    let mut payload = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut payload).await.map_err(io_error)?;
    Ok(payload)
}

fn message_type(payload: &[u8]) -> Option<String> {
    serde_json::from_slice::<TypeIn>(payload).ok().map(|t| t.kind)
}

fn refusal_of(payload: &[u8]) -> Option<HandshakeError> {
    if message_type(payload).as_deref() != Some("refused") {
        return None;
    }
    let r: RefusedMsg = serde_json::from_slice(payload).ok()?;
    Some(match (r.code.as_str(), r.versions) {
        ("version_mismatch", Some(v)) => {
            HandshakeError::VersionMismatch { core: v.core, window: v.window, core_protocol: v.core_protocol, window_protocol: v.window_protocol, update: v.update.unwrap_or(Side::Core) }
        }
        _ => HandshakeError::Refused { code: r.code, message: r.message },
    })
}

fn proof_message(key: &WindowKey, nonce: &[u8; 32], instance: &str, binding: &[u8]) -> Vec<u8> {
    parts(PROOF_CONTEXT, &[key.as_bytes().as_slice(), nonce.as_slice(), instance.as_bytes(), binding])
}

/// [`proof_message`] for one use ([`Meant::text`]).
fn meant_message(key: &WindowKey, nonce: &[u8; 32], instance: &str, binding: &[u8], meant: &str) -> Vec<u8> {
    parts(MEANT_CONTEXT, &[key.as_bytes().as_slice(), nonce.as_slice(), instance.as_bytes(), binding, meant.as_bytes()])
}

fn parts(context: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = Vec::with_capacity(context.len() + parts.iter().map(|p| p.len() + 4).sum::<usize>());
    m.extend_from_slice(context);
    for part in parts {
        m.extend_from_slice(&(part.len() as u32).to_le_bytes());
        m.extend_from_slice(part);
    }
    m
}

/// What the window's signature is meant for, as the window itself knows it: the transport it opened, and on WSS behind
/// a TLS-terminating proxy, where no binding value ties the signature to the connection, the core's authority. The core
/// knows the same from its own side, so a signature the window made for one core opens no link to another one over WSS,
/// also when the first core passed on the other one's challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Meant<'a> {
    /// A stream the caller opened itself and does not name ([`connect`], [`pair`]: the RDP link channel). A core never
    /// accepts it over WSS.
    Unstated,
    /// Over this transport. On WSS: a connection with a binding value.
    Over(Transport),
    /// WSS behind a proxy, to the core whose authority (DER) the window pinned.
    Proxied(&'a [u8]),
    /// WSS behind a proxy, to pair: no authority is pinned yet, so the signature names what the window was shown. A core
    /// accepts it only from a window that asks to pair, and links that window only after the proof of the code and when
    /// what the window was shown is of its own authority: a window that ended its TLS anywhere else gets no link.
    ProxiedPairing(Shown<'a>),
}

/// The certificates the other end of a window's TLS connection showed, and the server name the window asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown<'a> {
    pub name: &'a str,
    /// DER, the server's own certificate first.
    pub chain: &'a [Vec<u8>],
}

impl Shown<'_> {
    /// Whether the certificates verify against `authority` for the name.
    fn of_authority(&self, authority: &[u8]) -> bool {
        #[cfg(feature = "wss")]
        return crate::wss::chain_checks(authority, self.chain, self.name);
        // Without the WSS transport no link has certificates.
        #[cfg(not(feature = "wss"))]
        {
            let _ = authority;
            false
        }
    }
}

impl Meant<'_> {
    /// The text the signature covers.
    fn text(&self) -> String {
        match self {
            Meant::Unstated => String::new(),
            Meant::Over(t) => t.as_str().to_string(),
            Meant::Proxied(authority) => format!("wss authority={}", key::encode(&<[u8; 32]>::from(Sha256::digest(authority)))),
            Meant::ProxiedPairing(shown) => {
                let chain: Vec<&[u8]> = shown.chain.iter().map(Vec::as_slice).collect();
                let digest = Sha256::digest(parts(shown.name.as_bytes(), &chain));
                format!("wss pairing shown={}", key::encode(&<[u8; 32]>::from(digest)))
            }
        }
    }
}

/// Checks that `signature` is the window key's over this challenge for a link of this kind: the message that names its
/// use, or the message of a window that does not know the mark of the nonce (before v0.3.0). Such a window links as
/// before, but does not pair behind a proxy: its signature does not say where its TLS ended.
fn check_signature(key: &WindowKey, nonce: &[u8; 32], instance: &str, incoming: &Incoming, transport: Transport, pairing: Option<Option<Shown<'_>>>, signature: &[u8; 64]) -> Result<bool, NoUse> {
    let uses: Vec<Meant<'_>> = match transport {
        Transport::Wss if !incoming.binding.is_empty() => vec![Meant::Over(Transport::Wss)],
        Transport::Wss if pairing.is_some() => pairing.flatten().map(Meant::ProxiedPairing).into_iter().collect(),
        Transport::Wss => vec![Meant::Proxied(incoming.authority.as_deref().unwrap_or_default())],
        // Whoever holds one of these streams runs as the core's account already.
        t => vec![Meant::Over(t), Meant::Unstated],
    };
    if uses.iter().any(|m| key.verify(&meant_message(key, nonce, instance, &incoming.binding, &m.text()), signature)) {
        return Ok(true);
    }
    let earlier = key.verify(&proof_message(key, nonce, instance, &incoming.binding), signature);
    if earlier && transport == Transport::Wss && incoming.binding.is_empty() && pairing.is_some() {
        return Err(NoUse);
    }
    Ok(earlier)
}

/// The signature is good, but of a window that does not say what it is for where that is needed.
struct NoUse;

fn label_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_LABEL && !s.chars().any(char::is_control)
}

/// The accepting side's statement of the transport: the first frame on the core's stream, written before any byte of
/// the window is passed on. The window, as the accepting side of a local link, writes `local` itself; `partnerit-core
/// stdio` writes `ssh`. `wss` and `rdp` cannot be stated: only a core that accepted a TLS connection, or opened the RDP
/// link channel in its session, knows them ([`Stated::ByCore`]), and a core refuses them on the stream.
pub async fn state_transport<W: AsyncWrite + Unpin>(w: &mut W, transport: Transport) -> io::Result<()> {
    state(w, transport, None).await
}

/// The statement of an SSH link whose window forwards X11 (`partnerit-core stdio --x11`): `ssh` and the X11 values of
/// the login's environment ([`x11_from_env`]). The core gives them to the person's terminals only while this link is
/// the current one. An empty list is stated as no values (forwarding was asked for and nothing arrived).
pub async fn state_ssh_with_x11<W: AsyncWrite + Unpin>(w: &mut W, x11: &[(String, String)]) -> io::Result<()> {
    state(w, Transport::Ssh, Some(x11.iter().cloned().collect())).await
}

async fn state<W: AsyncWrite + Unpin>(w: &mut W, transport: Transport, x11: Option<BTreeMap<String, String>>) -> io::Result<()> {
    let msg = StatementMsg { kind: "transport".into(), transport, x11 };
    match write_message(w, &msg).await {
        Ok(()) => Ok(()),
        Err(HandshakeError::Io(e)) => Err(e),
        Err(e) => Err(io::Error::other(e.to_string())),
    }
}

/// What `partnerit-core stdio --pair-for <key>` tells the window before any byte of the core: the SSH login is the proof
/// for the first pairing, so the code travels in the same login as the link. Unix only, like `stdio`.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
pub enum PairingOffer<'a> {
    /// The core does not accept the key yet: its pairing code (`{"type":"pairing_code","code":"…"}`).
    Code(&'a PairingCode),
    /// The core accepts the key: no code (`{"type":"pairing_code"}`).
    Accepted,
    /// The core does not accept the key and no code could be had (`{"type":"pairing_code","unavailable":true}`).
    Unavailable,
}

#[derive(Serialize, Deserialize)]
struct PairingOfferMsg<'a> {
    #[serde(rename = "type", borrow)]
    kind: &'a str,
    #[serde(default, skip_serializing_if = "Option::is_none", borrow)]
    code: Option<&'a str>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unavailable: bool,
}

const PAIRING_OFFER: &str = "pairing_code";

/// Writes the pairing offer of an SSH link to the window's side of the stream (`partnerit-core stdio --pair-for`).
#[cfg(unix)]
pub async fn offer_pairing_code<W: AsyncWrite + Unpin>(w: &mut W, offer: PairingOffer<'_>) -> io::Result<()> {
    let msg = match offer {
        PairingOffer::Code(code) => PairingOfferMsg { kind: PAIRING_OFFER, code: Some(code.as_str()), unavailable: false },
        PairingOffer::Accepted => PairingOfferMsg { kind: PAIRING_OFFER, code: None, unavailable: false },
        PairingOffer::Unavailable => PairingOfferMsg { kind: PAIRING_OFFER, code: None, unavailable: true },
    };
    match write_message(w, &msg).await {
        Ok(()) => Ok(()),
        Err(HandshakeError::Io(e)) => Err(e),
        Err(e) => Err(io::Error::other(e.to_string())),
    }
}

/// Reads the pairing offer that comes before the core's first byte on an SSH link (the window's side): the code, or
/// `None` when the core accepts the key; `pairing_unavailable` when the core could not give a code.
pub(crate) async fn read_pairing_offer<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<PairingCode>, HandshakeError> {
    let payload = read_message(r).await?;
    let msg: PairingOfferMsg<'_> = serde_json::from_slice(&payload).map_err(|_| HandshakeError::Malformed("the pairing offer of an SSH link is not valid"))?;
    if msg.kind != PAIRING_OFFER {
        return Err(HandshakeError::Malformed("an SSH link opened with pairing did not start with the pairing offer"));
    }
    match (msg.code, msg.unavailable) {
        (_, true) => Err(HandshakeError::PairingUnavailable),
        (None, false) => Ok(None),
        (Some(text), false) => PairingCode::parse(text).map(Some).ok_or(HandshakeError::Malformed("the pairing offer of an SSH link carries no valid code")),
    }
}

/// The variables of X11 forwarding the core takes from the statement of an SSH link.
const X11_NAMES: &[&str] = &["DISPLAY", "XAUTHORITY"];
/// The longest X11 value taken.
const X11_VALUE_MAX: usize = 4096;

fn x11_value_ok(v: &str) -> bool {
    !v.is_empty() && v.len() <= X11_VALUE_MAX && !v.chars().any(char::is_control)
}

/// The X11 forwarding values of a login's environment, read through `get`: `DISPLAY` and the cookie file's path
/// `XAUTHORITY` (only when set: `sshd` sets none and the cookie goes to the default `~/.Xauthority`). Empty when there
/// is no `DISPLAY` (forwarding was not set up). Only the path of the cookie file is passed on, never the cookie.
pub fn x11_from_env(get: impl Fn(&str) -> Option<String>) -> Vec<(String, String)> {
    x11_values(Some(X11_NAMES.iter().filter_map(|k| get(k).map(|v| ((*k).to_string(), v))).collect()))
}

/// The values the core takes from a statement: both names are checked, `XAUTHORITY` alone is useless, and anything
/// else is ignored.
fn x11_values(raw: Option<BTreeMap<String, String>>) -> Vec<(String, String)> {
    let Some(map) = raw else { return Vec::new() };
    if !map.get("DISPLAY").is_some_and(|d| x11_value_ok(d)) {
        return Vec::new();
    }
    map.into_iter().filter(|(k, v)| X11_NAMES.contains(&k.as_str()) && x11_value_ok(v)).collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// The core's side.

/// How the core says whether it accepts a window key (the store of keys, `authorized_windows`, is the core program's).
/// It is asked only after the window has proved that it holds the key.
pub trait WindowKeys: Send + Sync {
    fn accepts(&self, key: &WindowKey) -> bool;
}

impl<F: Fn(&WindowKey) -> bool + Send + Sync> WindowKeys for F {
    fn accepts(&self, key: &WindowKey) -> bool {
        self(key)
    }
}

/// The core's facts and limits for every handshake it accepts.
#[derive(Clone)]
pub struct CoreConfig {
    /// The core's instance id: in the challenge (so the window signs it) and in the welcome.
    pub instance: String,
    pub host: String,
    pub account: String,
    /// Whether the core outlives the account's logout (Linux: lingering, `KillUserProcesses`). Always false on Windows,
    /// where signing out of the session ends the core; disconnecting an RDP session does not (job-rase).
    pub outlives_logout: bool,
    /// Whether the core runs where programs with a graphical interface can be shown. On Windows: in an interactive
    /// session of its account (a core started outside one, in session 0, has no desktop for its display sessions).
    /// True on the other systems, whose display sessions do not depend on where the core was started.
    pub interactive_session: bool,
    /// The transports the core offers.
    pub transports: Vec<Transport>,
    /// What the core can do, for the welcome ([`CoreInfo::capabilities`]); the core's program lists it.
    pub capabilities: Vec<String>,
    /// From the connection to a checked signature; a slower handshake is closed.
    pub time_limit: Duration,
    /// Where refusals and verified keys are logged (the source, the transport, the code, the public key).
    pub log: Option<Log>,
}

impl CoreConfig {
    pub fn new(instance: &str, host: &str, account: &str) -> CoreConfig {
        CoreConfig {
            instance: instance.into(),
            host: host.into(),
            account: account.into(),
            outlives_logout: true,
            interactive_session: true,
            transports: vec![Transport::Local],
            capabilities: Vec::new(),
            time_limit: CORE_TIME_LIMIT,
            log: None,
        }
    }
}

impl fmt::Debug for CoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreConfig")
            .field("instance", &self.instance)
            .field("host", &self.host)
            .field("account", &self.account)
            .field("outlives_logout", &self.outlives_logout)
            .field("interactive_session", &self.interactive_session)
            .field("transports", &self.transports)
            .field("capabilities", &self.capabilities.len())
            .field("time_limit", &self.time_limit)
            .finish_non_exhaustive()
    }
}

/// Where the transport of an incoming connection comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stated {
    /// The accepting side's statement is the first frame on the stream (the core's socket or named pipe).
    OnStream,
    /// The core accepted the connection itself: a WSS connection handed over by the front listener, or the RDP link
    /// channel the core opened in its Windows session.
    ByCore(Transport),
}

/// One incoming connection, as the core's program describes it.
#[derive(Clone, Debug)]
pub struct Incoming {
    pub stated: Stated,
    /// The transport's binding value: the TLS exporter on WSS, empty elsewhere. The window signs it, so a signature
    /// made for one TLS connection does not open another.
    pub binding: Vec<u8>,
    /// Who the attempt limits count against: the peer's address on WSS, the transport's name elsewhere.
    pub source: String,
    /// The certificate (DER) of the authority the window pins for this core: on WSS, the core's own certificate
    /// authority or the last certificate of its configured chain; `None` elsewhere. A pairing window receives it with
    /// the core's proof of the code (`paired`), and only then, so the window pins it only after the code proof over the
    /// binding value checked.
    pub authority: Option<Vec<u8>>,
}

/// Limits on handshakes per source.
#[derive(Clone, Copy, Debug)]
pub struct AttemptLimits {
    /// Failed handshakes allowed within `period`; past it the source gets a link only with a key the core accepts.
    pub max_failures: usize,
    pub period: Duration,
    /// Handshakes of the source in progress at the same time.
    pub max_open: usize,
}

impl Default for AttemptLimits {
    fn default() -> AttemptLimits {
        AttemptLimits { max_failures: 10, period: Duration::from_secs(60), max_open: 8 }
    }
}

/// The attempt counter of one core, shared by all its acceptors.
#[derive(Clone, Default)]
pub struct Attempts {
    limits: AttemptLimits,
    sources: Arc<Mutex<HashMap<String, SourceState>>>,
}

#[derive(Default)]
struct SourceState {
    failures: VecDeque<Instant>,
    open: usize,
}

/// Sources the counter keeps before it drops those that have nothing left to count.
const MAX_SOURCES: usize = 4096;

impl Attempts {
    pub fn new(limits: AttemptLimits) -> Attempts {
        Attempts { limits, sources: Default::default() }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, SourceState>> {
        self.sources.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn begin(&self, source: &str) -> Option<Slot> {
        let mut map = self.lock();
        let now = Instant::now();
        if map.len() >= MAX_SOURCES {
            map.retain(|_, s| s.open > 0 || s.failures.back().is_some_and(|t| now.duration_since(*t) < self.limits.period));
        }
        let s = map.entry(source.to_string()).or_default();
        while s.failures.front().is_some_and(|t| now.duration_since(*t) >= self.limits.period) {
            s.failures.pop_front();
        }
        if s.open >= self.limits.max_open {
            return None;
        }
        s.open += 1;
        let spent = s.failures.len() >= self.limits.max_failures;
        Some(Slot { attempts: self.clone(), source: source.to_string(), spent })
    }

    fn failed(&self, source: &str) {
        self.lock().entry(source.to_string()).or_default().failures.push_back(Instant::now());
    }
}

/// One handshake in progress; it stops counting as open when dropped.
struct Slot {
    attempts: Attempts,
    source: String,
    /// The source used up its failures: only a key the core accepts gets a link. Other people may share the address of
    /// the core's own window (a network behind one address, a proxy), and their failures must not lock it out; an
    /// accepted key needs no limit, because a signature cannot be found by trying.
    spent: bool,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut map = self.attempts.lock();
        if let Some(s) = map.get_mut(&self.source) {
            s.open = s.open.saturating_sub(1);
            if s.open == 0 && s.failures.is_empty() {
                map.remove(&self.source);
            }
        }
    }
}

/// What a window said in its hello, once its key is proved.
pub struct Hello {
    pub window_id: String,
    pub key: WindowKey,
    pub resume: Option<Resume>,
    /// The person's desktop for a local core (`DISPLAY` or `WAYLAND_DISPLAY`, `XAUTHORITY`, the session bus), as the
    /// window sent it.
    pub desktop: Option<Box<RawValue>>,
    /// The X11 values of an SSH link that forwards X11 (`DISPLAY`, and `XAUTHORITY` when the login had it), as
    /// `partnerit-core stdio` stated them; empty on any other link and when nothing was forwarded. Taken from the
    /// accepting side's statement, never from the window's own hello.
    pub x11: Vec<(String, String)>,
    /// The window offered zstd (`PROTOCOL.md`, section 2).
    pub zstd: bool,
    /// The window's version of PartnerIT and its protocols, as its hello stated them (compatible with the core's, or
    /// the handshake would have refused it). No behaviour of the core depends on them yet: a newer core that must
    /// treat an older window differently reads them here, and a window feature the core must know of becomes a
    /// capability list in the hello, as an optional field (an absent field: none).
    pub window_version: String,
    pub protocols: Protocols,
}

impl fmt::Debug for Hello {
    // The desktop and X11 values are shown by length only, like every payload of the link.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hello")
            .field("window_id", &self.window_id)
            .field("key", &self.key)
            .field("resume", &self.resume)
            .field("desktop", &self.desktop.as_ref().map(|d| d.get().len()))
            .field("x11", &self.x11.len())
            .field("zstd", &self.zstd)
            .field("window_version", &self.window_version)
            .field("protocols", &self.protocols)
            .finish()
    }
}

/// What a pairing handshake proved, kept until the core's program has added the key and the welcome goes out.
struct PairingState {
    code: PairingCode,
    core_nonce: [u8; 32],
    window_nonce: [u8; 32],
    binding: Vec<u8>,
    authority: Option<Vec<u8>>,
}

/// Accepts links for one core.
#[derive(Clone)]
pub struct Acceptor {
    config: Arc<CoreConfig>,
    keys: Arc<dyn WindowKeys>,
    attempts: Attempts,
    codes: Option<CodeFile>,
}

impl fmt::Debug for Acceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Acceptor").field("config", &self.config).finish_non_exhaustive()
    }
}

impl Acceptor {
    pub fn new(config: CoreConfig, keys: Arc<dyn WindowKeys>, attempts: Attempts) -> Acceptor {
        Acceptor { config: Arc::new(config), keys, attempts, codes: None }
    }

    /// Lets windows pair with the code in `codes`: a window whose key is not accepted yet and whose hello asks to pair
    /// is checked against it, and a match gives a [`Verified`] that [`Verified::is_pairing`]. Without it every
    /// pairing is refused with `no_pairing_code`.
    pub fn with_pairing(mut self, codes: CodeFile) -> Acceptor {
        self.codes = Some(codes);
        self
    }

    fn log(&self, line: &str) {
        if let Some(l) = &self.config.log {
            l(line);
        }
    }

    /// [`Acceptor::accept`] over one byte stream.
    pub async fn accept_stream<S>(&self, stream: S, incoming: Incoming) -> Result<Verified<ReadHalf<S>, WriteHalf<S>>, HandshakeError>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (r, w) = tokio::io::split(stream);
        self.accept(r, w, incoming).await
    }

    /// Runs the core's side of the handshake: the statement (when on the stream), the hello and the version check, the
    /// challenge, the signature and the key check, within the time limit. Nothing but these messages is read, and
    /// nothing but the challenge or a refusal is written. On failure the refusal is written (when the stream takes it)
    /// and the stream is shut down.
    pub async fn accept<R, W>(&self, mut read: R, mut write: W, incoming: Incoming) -> Result<Verified<R, W>, HandshakeError>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let Some(slot) = self.attempts.begin(&incoming.source) else {
            let e = HandshakeError::TooManyAttempts;
            self.log(&format!("handshake from {} refused: {}", incoming.source, e.code()));
            refuse_and_close(&mut write, &e).await;
            return Err(e);
        };
        let outcome = match timeout(self.config.time_limit, self.steps(&mut read, &mut write, &incoming, slot.spent)).await {
            Ok(r) => r,
            Err(_) => Err(HandshakeError::Timeout),
        };
        let spent = slot.spent;
        drop(slot);
        // Past the limit every failure is this one, and it does not extend the wait.
        let outcome = match outcome {
            Err(e) if spent && !matches!(e, HandshakeError::Io(_) | HandshakeError::VersionMismatch { .. }) => Err(HandshakeError::TooManyAttempts),
            o => o,
        };
        match outcome {
            Ok((transport, hello, pairing)) => {
                let what = if pairing.is_some() { "proved the pairing code" } else { "verified" };
                self.log(&format!("handshake from {} over {transport}: window key {} {what}", incoming.source, hello.key));
                Ok(Verified { read, write, hello, transport, config: self.config.clone(), keys: self.keys.clone(), pairing })
            }
            Err(e) => {
                if !spent {
                    self.attempts.failed(&incoming.source);
                }
                self.log(&format!("handshake from {} refused: {}", incoming.source, e.code()));
                refuse_and_close(&mut write, &e).await;
                Err(e)
            }
        }
    }

    async fn steps<R, W>(&self, read: &mut R, write: &mut W, incoming: &Incoming, spent: bool) -> Result<(Transport, Hello, Option<PairingState>), HandshakeError>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut x11 = Vec::new();
        let transport = match incoming.stated {
            Stated::ByCore(t) => t,
            Stated::OnStream => {
                let m = read_message(read).await?;
                let s: StatementMsg = serde_json::from_slice(&m).map_err(|_| HandshakeError::Malformed("expected the transport statement"))?;
                if s.kind != "transport" {
                    return Err(HandshakeError::Malformed("expected the transport statement"));
                }
                if matches!(s.transport, Transport::Wss | Transport::Rdp) {
                    return Err(HandshakeError::TransportRefused);
                }
                if s.transport == Transport::Ssh {
                    x11 = x11_values(s.x11);
                }
                s.transport
            }
        };

        // The version and the protocols first, read on their own: a window of an incompatible protocol may send a
        // hello of another shape, and is told the two versions rather than that its hello is malformed. Another
        // version with a compatible protocol is welcome.
        let m = read_message(read).await?;
        if message_type(&m).as_deref() != Some("hello") {
            return Err(HandshakeError::Malformed("expected the hello"));
        }
        let v: VersionIn = serde_json::from_slice(&m).map_err(|_| HandshakeError::Malformed("the hello has no version"))?;
        if !label_ok(&v.version) {
            return Err(HandshakeError::Malformed("the hello's version is not a version"));
        }
        let window_protocols = Protocols { current: v.protocol, oldest: v.min_protocol };
        if !Protocols::OURS.compatible(window_protocols) {
            return Err(HandshakeError::VersionMismatch {
                core: VERSION.into(),
                window: v.version,
                core_protocol: PROTOCOL,
                window_protocol: v.protocol,
                update: Side::to_update(Protocols::OURS, window_protocols),
            });
        }
        let h: HelloIn = serde_json::from_slice(&m).map_err(|_| HandshakeError::Malformed("the hello does not have the expected shape"))?;
        drop(m);
        if !label_ok(&h.window.id) {
            return Err(HandshakeError::Malformed("the window id is empty, too long or has control characters"));
        }
        let key = WindowKey::from_text(&h.window.key).ok_or(HandshakeError::Malformed("the window key is not an Ed25519 public key"))?;
        let resume = match h.resume {
            Some(r) if label_ok(&r.session) => Some(Resume { session: r.session, token: r.token.0 }),
            Some(_) => return Err(HandshakeError::Malformed("the resumed session id is empty, too long or has control characters")),
            None => None,
        };
        let window_nonce = match &h.pair {
            Some(p) => Some(key::decode::<32>(&p.nonce).ok_or(HandshakeError::Malformed("the pairing nonce is not 32 bytes"))?),
            None => None,
        };

        let mut nonce = key::random32().map_err(|_| io_error(io::Error::other("the system random generator failed")))?;
        nonce[32 - MEANT_MARK.len()..].copy_from_slice(&MEANT_MARK);
        let challenge = ChallengeMsg { kind: "challenge".into(), nonce: key::encode(&nonce), instance: self.config.instance.clone() };
        write_message(write, &challenge).await?;

        let m = read_message(read).await?;
        let p: ProofMsg = serde_json::from_slice(&m).map_err(|_| HandshakeError::Malformed("expected the proof"))?;
        if p.kind != "proof" {
            return Err(HandshakeError::Malformed("expected the proof"));
        }
        let signature: [u8; 64] = key::decode(&p.signature).ok_or(HandshakeError::BadSignature)?;
        let chain: Option<(String, Vec<Vec<u8>>)> = match p.shown {
            Some(s) => {
                let chain: Option<Vec<Vec<u8>>> = s.chain.iter().map(|c| key::decode_vec(c)).collect();
                Some((s.name, chain.ok_or(HandshakeError::Malformed("the certificates in the proof are not base64"))?))
            }
            None => None,
        };
        let shown = chain.as_ref().map(|(name, chain)| Shown { name, chain });
        match check_signature(&key, &nonce, &self.config.instance, incoming, transport, window_nonce.map(|_| shown), &signature) {
            Ok(true) => {}
            Ok(false) => return Err(HandshakeError::BadSignature),
            Err(NoUse) => {
                return Err(HandshakeError::VersionMismatch { core: VERSION.into(), window: v.version, core_protocol: PROTOCOL, window_protocol: v.protocol, update: Side::Window })
            }
        }
        let zstd = h.compression.iter().any(|c| c == "zstd");
        let hello = Hello { window_id: h.window.id, key, resume, desktop: h.desktop, x11, zstd, window_version: v.version, protocols: window_protocols };
        // A window that asked to pair with a key the core already accepts is simply welcomed; its code is not spent.
        // Except where the pairing delivers an authority to pin (WSS): there the code is proved even for a known key,
        // since the window may have lost its pinned authority, and only a code proof lets it pin one.
        if self.keys.accepts(&hello.key) && (window_nonce.is_none() || incoming.authority.is_none()) {
            return Ok((transport, hello, None));
        }
        if spent {
            return Err(HandshakeError::TooManyAttempts);
        }
        let Some(window_nonce) = window_nonce else { return Err(HandshakeError::KeyNotAccepted) };
        let proof: [u8; 32] = p.pairing_proof.as_deref().and_then(key::decode).ok_or(HandshakeError::Malformed("a pairing hello needs a pairing proof"))?;
        let Some(codes) = &self.codes else { return Err(HandshakeError::NoPairingCode) };
        let input = ProofInput { key: &hello.key, core_nonce: &nonce, window_nonce: &window_nonce, instance: &self.config.instance, binding: &incoming.binding };
        let mut matched = None;
        // The automatic code is for a window on the core's computer or behind the account's own login (SSH). A WSS
        // connection carries neither, so it can neither match that code nor use up its attempts. Nor those of the person's
        // code: a wrong proof is a failed handshake of its source (`AttemptLimits`).
        let own = transport != Transport::Wss;
        let check = codes.check(own, own, |code| {
            let ok = pairing::proof_checks(code, Role::Window, &input, &proof);
            if ok {
                matched = PairingCode::parse(code.as_str());
            }
            ok
        });
        match check {
            Ok(CodeCheck::Matched) => {
                let code = matched.expect("set by the match");
                // Behind a proxy no binding value says that this connection is the window's own: its certificates do.
                if transport == Transport::Wss && incoming.binding.is_empty() && !shown.is_some_and(|s| s.of_authority(incoming.authority.as_deref().unwrap_or_default())) {
                    return Err(HandshakeError::UntrustedCertificate);
                }
                Ok((transport, hello, Some(PairingState { code, core_nonce: nonce, window_nonce, binding: incoming.binding.clone(), authority: incoming.authority.clone() })))
            }
            Ok(CodeCheck::Wrong) => Err(HandshakeError::WrongPairingCode),
            Ok(CodeCheck::NoCode) => Err(HandshakeError::NoPairingCode),
            Err(_) => Err(HandshakeError::PairingUnavailable),
        }
    }
}

async fn refuse_and_close<W: AsyncWrite + Unpin>(write: &mut W, e: &HandshakeError) {
    if !matches!(e, HandshakeError::Io(_)) {
        let versions = match e {
            HandshakeError::VersionMismatch { core, window, core_protocol, window_protocol, update } => {
                Some(Versions { core: core.clone(), window: window.clone(), core_protocol: *core_protocol, window_protocol: *window_protocol, update: Some(*update) })
            }
            _ => None,
        };
        let msg = RefusedMsg { kind: "refused".into(), code: e.code().into(), message: e.message(), versions };
        let _ = timeout(REFUSAL_WRITE_LIMIT, write_message(write, &msg)).await;
    }
    let _ = timeout(REFUSAL_WRITE_LIMIT, write.shutdown()).await;
}

/// The per-link part of the welcome, chosen by the core's program (its window sessions).
#[derive(Debug)]
pub struct Welcome {
    /// The window session the link is attached to: the resumed one, or a new one.
    pub window_session: String,
    /// A fresh resume token for that session; the window presents it in the hello of its next link.
    pub resume_token: Secret,
    /// The link's generation: it grows with every link to the core.
    pub generation: u64,
    /// The pairings and revocations this window has not seen (at most [`MAX_KEY_CHANGES`], the newest).
    pub key_changes: Vec<KeyChange>,
    /// The window session's event numbers: the link's events continue them (not sent in the welcome).
    pub events: crate::conn::EventSeq,
}

/// A handshake whose window key is proved and accepted, or whose window proved the pairing code
/// ([`Verified::is_pairing`]). The core's program reads the hello, decides on the window session and then opens the
/// link ([`Verified::welcome`]) or refuses it. A pairing window is welcomed only once the program has added its key
/// (after the confirmation in an attached window, outside the handshake's time limit).
pub struct Verified<R, W> {
    read: R,
    write: W,
    hello: Hello,
    transport: Transport,
    config: Arc<CoreConfig>,
    keys: Arc<dyn WindowKeys>,
    pairing: Option<PairingState>,
}

impl<R, W> fmt::Debug for Verified<R, W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verified").field("transport", &self.transport).field("hello", &self.hello).finish_non_exhaustive()
    }
}

impl<R, W> Verified<R, W>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    pub fn hello(&self) -> &Hello {
        &self.hello
    }

    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// Whether the window proved the pairing code rather than an accepted key: the core's program must add the key
    /// (after asking an attached window to confirm) before it welcomes the window.
    pub fn is_pairing(&self) -> bool {
        self.pairing.is_some()
    }

    /// Opens the link and sends the welcome at once: [`Verified::open`], then [`Opening::send`]. For a program that has
    /// nothing to do between the two.
    pub async fn welcome(self, welcome: Welcome, opts: Options) -> Result<(Hello, CoreEnd, Requests), HandshakeError> {
        let (hello, end, requests, opening) = self.open(welcome, opts).await?;
        opening.send().await?;
        Ok((hello, end, requests))
    }

    /// Makes the core's end of the link and the welcome that waits to be sent ([`Opening::send`]). The program takes the
    /// link into use in between: a window acts the moment it reads the welcome, so whatever it may rely on then (it is
    /// the attached window, its questions are asked on this link) has to be true before. Until the welcome is sent
    /// nothing of the window is read, and what the core sends on the link waits behind the welcome. A pairing window
    /// first gets the core's proof of the code (`paired`); its link is opened only when the core now accepts its key, and
    /// refused with `window_key_not_accepted` otherwise.
    pub async fn open(mut self, welcome: Welcome, opts: Options) -> Result<(Hello, CoreEnd, Requests, Opening<R, W>), HandshakeError> {
        if let Some(p) = self.pairing.take() {
            if !self.keys.accepts(&self.hello.key) {
                let e = HandshakeError::KeyNotAccepted;
                refuse_and_close(&mut self.write, &e).await;
                return Err(e);
            }
            let input = ProofInput { key: &self.hello.key, core_nonce: &p.core_nonce, window_nonce: &p.window_nonce, instance: &self.config.instance, binding: &p.binding };
            let proof = pairing::prove(&p.code, Role::Core, &input);
            let authority = p.authority.as_deref().map(key::encode);
            let authority_proof = p.authority.as_deref().map(|a| key::encode(&pairing::prove_authority(&p.code, &input, a)));
            write_message(&mut self.write, &PairedMsg { kind: "paired".into(), proof: key::encode(&proof), authority, authority_proof }).await?;
        }
        // Compression when the window offered it and this end does too.
        let zstd = self.hello.zstd && opts.compression;
        let core = CoreInfo {
            instance: self.config.instance.clone(),
            host: self.config.host.clone(),
            account: self.config.account.clone(),
            version: VERSION.into(),
            protocol: PROTOCOL,
            min_protocol: MIN_PROTOCOL,
            capabilities: self.config.capabilities.clone(),
            build: BUILD.map(str::to_string),
        };
        let msg = WelcomeOut {
            kind: "welcome",
            core: &core,
            transport: self.transport,
            window_session: &welcome.window_session,
            resume_token: &welcome.resume_token,
            generation: welcome.generation,
            outlives_logout: self.config.outlives_logout,
            interactive_session: self.config.interactive_session,
            transports: &self.config.transports,
            key_changes: &welcome.key_changes,
            compression: zstd.then_some("zstd"),
            x11: !self.hello.x11.is_empty(),
        };
        let welcome_frame = message_frame(&msg)?;
        let (end, requests) = CoreEnd::new(opts, zstd, welcome.events.clone());
        let opening = Opening { read: self.read, write: self.write, welcome: welcome_frame, end: end.clone() };
        Ok((self.hello, end, requests, opening))
    }

    /// Refuses the link with a code and a message the window shows, and closes the stream.
    pub async fn refuse(mut self, code: &str, message: &str) {
        refuse_and_close(&mut self.write, &HandshakeError::Refused { code: code.into(), message: message.into() }).await;
    }
}

/// A link whose welcome is not sent yet ([`Verified::open`]). The program always sends it ([`Opening::send`]), also when it
/// closed the link meanwhile: the window then reads the welcome and the reason of the end behind it.
pub struct Opening<R, W> {
    read: R,
    write: W,
    /// The welcome as a frame, zeroed when dropped (it carries the resume token).
    welcome: Zeroizing<Vec<u8>>,
    end: CoreEnd,
}

impl<R, W> Opening<R, W>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    /// Sends the welcome; from here on the core's end reads the window's frames. A welcome that cannot be written within
    /// [`CORE_TIME_LIMIT`] ends the link ([`CoreEnd::closed`]), so a program that attached it sees it end.
    pub async fn send(mut self) -> Result<(), HandshakeError> {
        let written = timeout(CORE_TIME_LIMIT, write_frame(&mut self.write, &self.welcome)).await.unwrap_or(Err(HandshakeError::Timeout));
        match written {
            Ok(()) => self.end.run(self.read, self.write),
            Err(_) => self.end.fail(),
        }
        written
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The window's side.

/// What a window sends in its hello.
#[derive(Clone, Copy)]
pub struct WindowHello<'a> {
    /// The window installation's id.
    pub id: &'a str,
    pub key: &'a WindowKeyPair,
    pub resume: Option<&'a Resume>,
    pub desktop: Option<&'a RawValue>,
}

impl fmt::Debug for WindowHello<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowHello")
            .field("id", &self.id)
            .field("key", &self.key)
            .field("resume", &self.resume)
            .field("desktop", &self.desktop.map(|d| d.get().len()))
            .finish()
    }
}

/// The core's welcome, as the window receives it.
#[derive(Debug)]
pub struct Welcomed {
    pub core: CoreInfo,
    /// The transport the accepting side stated (or the core knew).
    pub transport: Transport,
    pub window_session: String,
    pub resume_token: Secret,
    pub generation: u64,
    pub outlives_logout: bool,
    /// Whether the core runs where GUI programs can be shown ([`CoreConfig::interactive_session`]).
    pub interactive_session: bool,
    pub transports: Vec<Transport>,
    /// Whether this handshake paired the window's key (and the core proved that it knows the code).
    pub paired: bool,
    /// The certificate (DER) of the authority the core sent with its proof of the code (WSS pairing only).
    pub authority: Option<Vec<u8>>,
    /// The pairings and revocations on this core that no window has seen yet, newest last.
    pub key_changes: Vec<KeyChange>,
    /// Both ends offered zstd: the link compresses (`PROTOCOL.md`, section 3).
    pub zstd: bool,
    /// The core holds a forwarded `DISPLAY` of this link (`stdio` found one): the person's terminals opened from this
    /// link get it. False when no forwarding was asked for, and when it was asked for and brought no display.
    pub x11: bool,
}

/// Runs the window's side of the handshake on a stream and leaves the stream at the link's first frame. `binding` is
/// the transport's binding value (the TLS exporter on WSS, empty elsewhere). A window that is the accepting side (a
/// local link) writes its [`state_transport`] first.
pub async fn window_handshake<R, W>(read: &mut R, write: &mut W, hello: &WindowHello<'_>, meant: Meant<'_>, binding: &[u8], time_limit: Duration) -> Result<Welcomed, HandshakeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match timeout(time_limit, window_steps(read, write, hello, None, meant, binding, false)).await {
        Ok(r) => r,
        Err(_) => Err(HandshakeError::Timeout),
    }
}

/// Runs the window's side of a pairing handshake: like [`window_handshake`], and when the core does not accept the
/// window's key yet, the window proves `code` and the core proves it back before its welcome. A core that already
/// accepts the key welcomes the window without spending the code ([`Welcomed::paired`] is false). `time_limit` must
/// allow for a confirmation in an attached window ([`crate::pairing::PAIRING_TIME_LIMIT`]).
pub async fn window_pairing_handshake<R, W>(read: &mut R, write: &mut W, hello: &WindowHello<'_>, code: &PairingCode, meant: Meant<'_>, binding: &[u8], time_limit: Duration) -> Result<Welcomed, HandshakeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match timeout(time_limit, window_steps(read, write, hello, Some(code), meant, binding, false)).await {
        Ok(r) => r,
        Err(_) => Err(HandshakeError::Timeout),
    }
}

/// Writes a message of the window. A core that refuses early (its transport is switched off) may have closed the stream
/// before it reads this one: the write fails then, and the reason of the refusal is what waits to be read.
async fn write_or_refusal<R, W, T>(read: &mut R, write: &mut W, msg: &T) -> Result<(), HandshakeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let Err(e) = write_message(write, msg).await else { return Ok(()) };
    let refused = match timeout(REFUSAL_WRITE_LIMIT, read_message(read)).await {
        Ok(Ok(m)) => refusal_of(&m),
        _ => None,
    };
    Err(refused.unwrap_or(e))
}

/// `zstd`: offer compression (only a handshake that opens the link's end offers it).
async fn window_steps<R, W>(read: &mut R, write: &mut W, hello: &WindowHello<'_>, code: Option<&PairingCode>, meant: Meant<'_>, binding: &[u8], zstd: bool) -> Result<Welcomed, HandshakeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let key = hello.key.public();
    let window_nonce = match code {
        Some(_) => Some(key::random32().map_err(|_| io_error(io::Error::other("the system random generator failed")))?),
        None => None,
    };
    let msg = HelloOut {
        kind: "hello",
        version: VERSION,
        protocol: PROTOCOL,
        min_protocol: MIN_PROTOCOL,
        window: WindowOut { id: hello.id, key: key.to_text() },
        resume: hello.resume.map(|r| ResumeOut { session: &r.session, token: &r.token }),
        desktop: hello.desktop,
        pair: window_nonce.map(|n| PairOut { nonce: key::encode(&n) }),
        compression: if zstd { &["zstd"] } else { &[] },
    };
    write_or_refusal(read, write, &msg).await?;

    let m = read_message(read).await?;
    if let Some(e) = refusal_of(&m) {
        return Err(e);
    }
    let c: ChallengeMsg = serde_json::from_slice(&m).map_err(|_| HandshakeError::Malformed("expected the challenge"))?;
    if c.kind != "challenge" || !label_ok(&c.instance) {
        return Err(HandshakeError::Malformed("expected the challenge"));
    }
    let nonce: [u8; 32] = key::decode(&c.nonce).ok_or(HandshakeError::Malformed("the nonce is not 32 bytes"))?;
    let too_old = || HandshakeError::VersionMismatch { core: "before 0.3.0".into(), window: VERSION.into(), core_protocol: PROTOCOL, window_protocol: PROTOCOL, update: Side::Core };
    let shown = match meant {
        // A core without the mark (before v0.3.0) does not check where the window's TLS ended.
        Meant::ProxiedPairing(_) if !nonce.ends_with(&MEANT_MARK) => return Err(too_old()),
        Meant::ProxiedPairing(s) => Some(ShownMsg { name: s.name.into(), chain: s.chain.iter().map(|c| key::encode(c)).collect() }),
        _ => None,
    };
    // A core without the mark (before v0.3.0) checks the message without the use.
    let signed = if nonce.ends_with(&MEANT_MARK) { meant_message(&key, &nonce, &c.instance, binding, &meant.text()) } else { proof_message(&key, &nonce, &c.instance, binding) };
    let signature = hello.key.sign(&signed);
    let pairing = match (code, &window_nonce) {
        (Some(code), Some(window_nonce)) => Some((code, ProofInput { key: &key, core_nonce: &nonce, window_nonce, instance: &c.instance, binding })),
        _ => None,
    };
    let pairing_proof = pairing.as_ref().map(|(code, input)| key::encode(&pairing::prove(code, Role::Window, input)));
    write_or_refusal(read, write, &ProofMsg { kind: "proof".into(), signature: key::encode(&signature), pairing_proof, shown }).await?;

    let mut m = read_message(read).await?;
    if let Some(e) = refusal_of(&m) {
        return Err(e);
    }
    let mut paired = false;
    let mut authority = None;
    if message_type(&m).as_deref() == Some("paired") {
        let Some((code, input)) = &pairing else { return Err(HandshakeError::Malformed("the core sent `paired` to a window that did not ask to pair")) };
        let p: PairedMsg = serde_json::from_slice(&m).map_err(|_| HandshakeError::Malformed("`paired` does not have the expected shape"))?;
        let proof: [u8; 32] = key::decode(&p.proof).ok_or(HandshakeError::BadPairingProof)?;
        if !pairing::proof_checks(code, Role::Core, input, &proof) {
            return Err(HandshakeError::BadPairingProof);
        }
        authority = match p.authority {
            Some(text) => Some(key::decode_vec(&text).ok_or(HandshakeError::Malformed("the authority in `paired` is not base64"))?),
            None => None,
        };
        // The authority is what this window will trust for this core from now on. Where no binding value ties it to the
        // code, only a proof of its own does.
        if let Some(a) = &authority {
            let proved = match &p.authority_proof {
                Some(t) => pairing::authority_checks(code, input, a, &key::decode::<32>(t).ok_or(HandshakeError::BadPairingProof)?),
                None => !matches!(meant, Meant::ProxiedPairing(_)),
            };
            if !proved {
                return Err(HandshakeError::BadPairingProof);
            }
        }
        paired = true;
        m = read_message(read).await?;
        if let Some(e) = refusal_of(&m) {
            return Err(e);
        }
    }
    if message_type(&m).as_deref() != Some("welcome") {
        return Err(HandshakeError::Malformed("expected the welcome"));
    }
    let w: WelcomeIn = serde_json::from_slice(&m).map_err(|_| HandshakeError::Malformed("the welcome does not have the expected shape"))?;
    if w.core.instance != c.instance {
        return Err(HandshakeError::Malformed("the welcome names another core instance than the challenge"));
    }
    // The core checked the protocols before its challenge; a welcome of an incompatible one is refused here as well.
    // Another version is fine (job-q38c).
    if !label_ok(&w.core.version) {
        return Err(HandshakeError::Malformed("the welcome's version is not a version"));
    }
    if !w.core.protocols().compatible(Protocols::OURS) {
        let update = Side::to_update(w.core.protocols(), Protocols::OURS);
        return Err(HandshakeError::VersionMismatch { core: w.core.version, window: VERSION.into(), core_protocol: w.core.protocol, window_protocol: PROTOCOL, update });
    }
    let mut core = w.core;
    // The core's own list, kept as data: only labels, and not more than a welcome can reasonably carry.
    core.capabilities.retain(|c| label_ok(c));
    core.capabilities.truncate(MAX_CAPABILITIES);
    Ok(Welcomed {
        core,
        transport: w.transport,
        window_session: w.window_session,
        resume_token: w.resume_token.0,
        generation: w.generation,
        outlives_logout: w.outlives_logout,
        interactive_session: w.interactive_session,
        transports: w.transports,
        paired,
        authority,
        key_changes: w.key_changes,
        zstd: zstd && w.compression.as_deref() == Some("zstd"),
        x11: w.x11,
    })
}

/// Runs the window's side of the handshake and opens the link, on a stream the caller opened itself and does not name
/// ([`Meant::Unstated`]).
pub async fn connect<R, W>(read: R, write: W, hello: &WindowHello<'_>, binding: &[u8], time_limit: Duration, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    connect_meant(read, write, hello, Meant::Unstated, binding, time_limit, opts).await
}

/// [`connect`] with what the window's signature is meant for.
pub async fn connect_meant<R, W>(mut read: R, mut write: W, hello: &WindowHello<'_>, meant: Meant<'_>, binding: &[u8], time_limit: Duration, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let welcomed = match timeout(time_limit, window_steps(&mut read, &mut write, hello, None, meant, binding, opts.compression)).await {
        Ok(r) => r?,
        Err(_) => return Err(HandshakeError::Timeout),
    };
    let (end, questions) = WindowEnd::from_parts(read, write, opts, welcomed.zstd);
    Ok((welcomed, end, questions))
}

/// [`connect_meant`] over one byte stream.
pub async fn connect_stream<S>(stream: S, hello: &WindowHello<'_>, meant: Meant<'_>, binding: &[u8], time_limit: Duration, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (r, w) = tokio::io::split(stream);
    connect_meant(r, w, hello, meant, binding, time_limit, opts).await
}

/// Runs the window's side of a pairing handshake ([`window_pairing_handshake`]) and opens the link, on a stream the
/// caller opened itself and does not name ([`Meant::Unstated`]).
pub async fn pair<R, W>(read: R, write: W, hello: &WindowHello<'_>, code: &PairingCode, binding: &[u8], time_limit: Duration, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    pair_meant(read, write, hello, code, Meant::Unstated, binding, time_limit, opts).await
}

/// [`pair`] with what the window's signature is meant for.
#[allow(clippy::too_many_arguments)]
pub async fn pair_meant<R, W>(mut read: R, mut write: W, hello: &WindowHello<'_>, code: &PairingCode, meant: Meant<'_>, binding: &[u8], time_limit: Duration, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let welcomed = match timeout(time_limit, window_steps(&mut read, &mut write, hello, Some(code), meant, binding, opts.compression)).await {
        Ok(r) => r?,
        Err(_) => return Err(HandshakeError::Timeout),
    };
    let (end, questions) = WindowEnd::from_parts(read, write, opts, welcomed.zstd);
    Ok((welcomed, end, questions))
}

/// [`pair_meant`] over one byte stream.
pub async fn pair_stream<S>(stream: S, hello: &WindowHello<'_>, code: &PairingCode, meant: Meant<'_>, binding: &[u8], time_limit: Duration, opts: Options) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (r, w) = tokio::io::split(stream);
    pair_meant(r, w, hello, code, meant, binding, time_limit, opts).await
}

#[cfg(test)]
mod mismatch_tests {
    use super::*;

    #[test]
    fn two_builds_of_one_version_are_told_apart_only_when_the_core_names_its_build() {
        assert!(!other_build("0.3.2", Some("abc"), "0.3.2", Some("abc")), "a released pair");
        assert!(other_build("0.3.2", Some("def"), "0.3.2", Some("abc")), "a test build of the window");
        assert!(other_build("0.3.2", None, "0.3.2", Some("abc")), "a window built by hand");
        assert!(!other_build("0.3.2", Some("abc"), "0.3.2", None), "a core without a stamp is accepted silently");
        assert!(!other_build("0.3.2", Some("def"), "0.3.1", Some("abc")), "other versions are shown as versions");
        // The field is optional on the wire both ways.
        let old = r#"{"instance":"i","host":"h","account":"a","version":"0.3.1","protocol":1,"min_protocol":1,"capabilities":[]}"#;
        let core: CoreInfo = serde_json::from_str(old).unwrap();
        assert_eq!(core.build, None);
        assert_eq!(serde_json::to_string(&core).unwrap(), old);
    }

    #[test]
    fn the_core_version_and_the_side_are_read_back_from_a_mismatch() {
        let e = HandshakeError::VersionMismatch { core: "0.2.8".into(), window: "0.2.10".into(), core_protocol: 0, window_protocol: 1, update: Side::Core };
        assert_eq!(mismatch_core_version(&e.to_string()), Some("0.2.8"));
        assert_eq!(mismatch_update(&e.to_string()), Some(Side::Core));
        let e = HandshakeError::VersionMismatch { core: "0.3.0".into(), window: "0.2.10".into(), core_protocol: 2, window_protocol: 1, update: Side::Window };
        assert_eq!(mismatch_update(&e.to_string()), Some(Side::Window));
        assert_eq!(mismatch_core_version("link_lost: the link ended"), None);
        assert_eq!(mismatch_update("link_lost: the link ended"), None);
        assert_eq!(mismatch_core_version("the core is PartnerIT $(x) and the window is PartnerIT 0.2.9"), None);
    }

    fn p(current: u32, oldest: u32) -> Protocols {
        Protocols { current, oldest }
    }

    /// The rule: the older current protocol of the two must be one both still accept.
    #[test]
    fn protocols_are_compatible_when_both_accept_the_older_current_one() {
        // Equal protocols, whatever the versions.
        assert!(p(1, 1).compatible(p(1, 1)));
        // A newer end that still speaks the older one.
        assert!(p(3, 1).compatible(p(1, 1)) && p(1, 1).compatible(p(3, 1)));
        assert!(p(3, 2).compatible(p(2, 2)));
        // A newer end that dropped the older one.
        assert!(!p(3, 2).compatible(p(1, 1)) && !p(1, 1).compatible(p(3, 2)));
        // An end before protocol numbers links with none of today's.
        assert!(!Protocols::BEFORE.compatible(Protocols::OURS) && !Protocols::OURS.compatible(Protocols::BEFORE));
        assert!(Protocols::OURS.compatible(Protocols::OURS));
    }

    #[test]
    fn the_side_to_update_is_the_one_too_old_for_the_other() {
        assert_eq!(Side::to_update(Protocols::BEFORE, Protocols::OURS), Side::Core);
        assert_eq!(Side::to_update(Protocols::OURS, Protocols::BEFORE), Side::Window);
        assert_eq!(Side::to_update(p(1, 1), p(3, 2)), Side::Core);
        assert_eq!(Side::to_update(p(3, 2), p(1, 1)), Side::Window);
    }
}
