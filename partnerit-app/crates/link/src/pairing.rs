//! Pairing: how a core comes to accept a window key (`PROTOCOL.md`, section 2, "Pairing").
//!
//! `partnerit-core pair` issues a one-time code ([`PairingCode`]: 16 characters, 80 random bits, valid
//! [`CODE_LIFETIME`], one pairing) into the code file in the core's private runtime directory
//! ([`CodeFile`]). A window that knows the code runs the pairing handshake ([`crate::pair`]): both sides prove that they
//! know it by an HMAC-SHA256 keyed with the code over the window's public key, both nonces of the handshake, the core's
//! instance id and the transport's binding value, so a proof opens no other handshake and the code itself never
//! travels. On the local transport the window reads the automatic code from its file itself (or issues one; the code
//! `partnerit-core pair` shows a person is a different one, so an automatic pairing never spends it); over SSH `partnerit-core stdio --pair-for` sends it in the link's own login; over RDP
//! the PowerShell worker the window starts in the link's own RDP connection runs `partnerit-core pair --for <window
//! key>` and hands the code to the window; over WSS the person types it.

use crate::key::WindowKey;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

/// The code file's name in the core's private runtime directory (the directory of the core's socket).
pub const CODE_FILE: &str = "pairing_code";
/// The file of the code an automatic pairing spends (the local transport, `stdio --pair-for`, `pair --for`). It is a
/// code of its own, so an automatic pairing never takes the code that `partnerit-core pair` showed a person, who may be
/// typing it into a WSS window at that moment.
pub const AUTOMATIC_CODE_FILE: &str = "pairing_code_automatic";
/// The lock file next to it: every reader and writer of the code file holds it.
const LOCK_FILE: &str = "pairing_code.lock";
/// The characters of a code: 16 of them carry 80 random bits.
pub const CODE_LEN: usize = 16;
/// How long a code is valid after it was issued.
pub const CODE_LIFETIME: Duration = Duration::from_secs(10 * 60);
/// How many handshakes over the account's own transports (local, SSH, RDP) may try a code; the fifth wrong one spends it. Over
/// WSS anybody who reaches the port can send a proof, so a wrong one counts against its source alone
/// ([`crate::AttemptLimits`]): 80 random bits that are valid for ten minutes are not guessed at that rate.
pub const CODE_ATTEMPTS: u32 = 5;
/// How long a pairing window waits for the core's welcome by default: longer than [`crate::WINDOW_TIME_LIMIT`],
/// because an attached window may have to confirm the pairing first ([`CONFIRMATION_TIME_LIMIT`]).
pub const PAIRING_TIME_LIMIT: Duration = Duration::from_secs(150);
/// How long a core waits for an attached window to confirm a new pairing, by default; without an answer by then the
/// pairing is declined.
pub const CONFIRMATION_TIME_LIMIT: Duration = Duration::from_secs(120);

/// Crockford's base32: no I, L, O or U, so a code read aloud or typed is hard to get wrong.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// What the window's and the core's code proofs start with; the role follows it.
const MAC_CONTEXT: &[u8] = b"PartnerIT link: pairing code proof\0";

/// A pairing code in its canonical form (16 characters of [`ALPHABET`]). Never shown by `Debug`; zeroed when dropped.
pub struct PairingCode(Zeroizing<String>);

impl PairingCode {
    /// A new code from 10 random bytes of the system's generator.
    pub fn generate() -> io::Result<PairingCode> {
        let mut bytes = Zeroizing::new([0u8; 10]);
        getrandom::fill(bytes.as_mut()).map_err(|_| io::Error::other("the system random generator failed"))?;
        let mut bits: u128 = 0;
        for b in bytes.iter() {
            bits = (bits << 8) | u128::from(*b);
        }
        let mut s = Zeroizing::new(String::with_capacity(CODE_LEN));
        for i in (0..CODE_LEN).rev() {
            s.push(ALPHABET[((bits >> (5 * i)) & 31) as usize] as char);
        }
        bits.zeroize();
        Ok(PairingCode(s))
    }

    /// A code as a person typed it: case, spaces and dashes do not matter, and the letters Crockford's base32 reads
    /// as digits (I and L as 1, O as 0) are read so. `None` when it is not 16 characters of the alphabet.
    pub fn parse(text: &str) -> Option<PairingCode> {
        let mut s = Zeroizing::new(String::with_capacity(CODE_LEN));
        for c in text.chars() {
            if c == '-' || c.is_whitespace() {
                continue;
            }
            let c = match c.to_ascii_uppercase() {
                'I' | 'L' => '1',
                'O' => '0',
                c => c,
            };
            if !c.is_ascii() || !ALPHABET.contains(&(c as u8)) || s.len() == CODE_LEN {
                return None;
            }
            s.push(c);
        }
        (s.len() == CODE_LEN).then_some(PairingCode(s))
    }

    /// The canonical 16 characters: the key of the code proofs.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The code in four groups of four (`ABCD-EFGH-JKMN-PQRS`), as `partnerit-core pair` prints it.
    pub fn grouped(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(CODE_LEN + 3));
        for (i, c) in self.0.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        out
    }
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingCode(hidden)")
    }
}

/// What the core's proof of the authority it gives starts with.
const AUTHORITY_CONTEXT: &[u8] = b"PartnerIT link: pairing authority proof\0";

/// Who makes a code proof. The two roles give different values, so the core cannot answer with the window's proof.
#[derive(Clone, Copy)]
pub(crate) enum Role {
    Window,
    Core,
}

/// What a code proof covers besides the role: everything that names this one handshake.
pub(crate) struct ProofInput<'a> {
    pub key: &'a WindowKey,
    pub core_nonce: &'a [u8; 32],
    pub window_nonce: &'a [u8; 32],
    pub instance: &'a str,
    pub binding: &'a [u8],
}

fn mac(code: &PairingCode, role: Role, input: &ProofInput<'_>) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(code.as_str().as_bytes()).expect("HMAC takes a key of any length");
    m.update(MAC_CONTEXT);
    let role: &[u8] = match role {
        Role::Window => b"window",
        Role::Core => b"core",
    };
    for part in [role, input.key.as_bytes().as_slice(), input.core_nonce.as_slice(), input.window_nonce.as_slice(), input.instance.as_bytes(), input.binding] {
        m.update(&(part.len() as u32).to_le_bytes());
        m.update(part);
    }
    m
}

/// The code proof of `role`: HMAC-SHA256 keyed with the canonical code over the context, then the role, the window's
/// public key, the core's nonce, the window's nonce, the core's instance id and the binding value, each preceded by its
/// length (u32 little-endian).
pub(crate) fn prove(code: &PairingCode, role: Role, input: &ProofInput<'_>) -> [u8; 32] {
    mac(code, role, input).finalize().into_bytes().into()
}

fn authority_mac(code: &PairingCode, input: &ProofInput<'_>, authority: &[u8]) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(code.as_str().as_bytes()).expect("HMAC takes a key of any length");
    m.update(AUTHORITY_CONTEXT);
    m.update(&prove(code, Role::Core, input));
    m.update(authority);
    m
}

/// The core's proof that `authority` is the one it gives in this pairing: HMAC-SHA256 keyed with the canonical code over
/// a context of its own, the core's code proof (32 bytes, which names this handshake) and the authority's certificate.
pub(crate) fn prove_authority(code: &PairingCode, input: &ProofInput<'_>, authority: &[u8]) -> [u8; 32] {
    authority_mac(code, input, authority).finalize().into_bytes().into()
}

/// Checks [`prove_authority`] in constant time.
pub(crate) fn authority_checks(code: &PairingCode, input: &ProofInput<'_>, authority: &[u8], proof: &[u8]) -> bool {
    authority_mac(code, input, authority).verify_slice(proof).is_ok()
}

/// Checks a code proof in constant time.
pub(crate) fn proof_checks(code: &PairingCode, role: Role, input: &ProofInput<'_>, proof: &[u8]) -> bool {
    mac(code, role, input).verify_slice(proof).is_ok()
}

/// What the code file holds.
#[derive(Serialize, Deserialize)]
struct Stored {
    code: String,
    /// Unix seconds after which the code is no longer valid.
    expires: u64,
    /// The handshakes that have tried it.
    attempts: u32,
}

impl Drop for Stored {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

/// The result of checking a window's proof against the code file.
#[derive(Debug, PartialEq, Eq)]
pub enum CodeCheck {
    /// The proof checks; the code is spent.
    Matched,
    /// The proof does not check; the attempt is counted (and the fifth spends the code).
    Wrong,
    /// There is no valid code: none was issued, it expired, or it was spent.
    NoCode,
}

/// The code file of one core: at most one code at a time, `0600` in the core's private runtime directory. Every
/// reader and writer holds an exclusive lock on the lock file next to it, so `partnerit-core pair`, the window and
/// the core's handshakes (up to eight at once) see one sequence of changes; the file is replaced by renaming a new
/// one into place.
///
/// There are two codes in a directory: the person's ([`CodeFile::in_dir`], what `partnerit-core pair` issues) and the
/// automatic one ([`CodeFile::automatic_in_dir`], what a window or `--pair-for` takes without a person). A proof is
/// checked against both ([`CodeFile::check`]); each is spent by its own match.
#[derive(Clone, Debug)]
pub struct CodeFile {
    dir: PathBuf,
    name: &'static str,
}

/// Handshakes of this process take their turn here before they take the file lock (an advisory lock is per open
/// file, and this keeps the threads of one core from waiting on each other inside the kernel).
static IN_PROCESS: Mutex<()> = Mutex::new(());

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Creates (or opens) a file readable and writable by the account only. On Unix the mode is set at creation, never by
/// a later change.
fn open_private(path: &Path, create_new: bool) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true).write(true);
    if create_new {
        o.create_new(true);
    } else {
        o.create(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

impl CodeFile {
    /// The code file in `dir`, the core's private runtime directory.
    pub fn in_dir(dir: &Path) -> CodeFile {
        CodeFile { dir: dir.to_path_buf(), name: CODE_FILE }
    }

    /// The automatic code of the same directory: the one an automatic pairing issues and spends.
    pub fn automatic_in_dir(dir: &Path) -> CodeFile {
        CodeFile { dir: dir.to_path_buf(), name: AUTOMATIC_CODE_FILE }
    }

    fn sibling(&self, name: &'static str) -> CodeFile {
        CodeFile { dir: self.dir.clone(), name }
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(self.name)
    }

    fn locked<T>(&self, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let _turn = IN_PROCESS.lock().unwrap_or_else(|p| p.into_inner());
        let lock = open_private(&self.dir.join(LOCK_FILE), false)?;
        lock.lock()?;
        let out = f();
        let _ = lock.unlock();
        out
    }

    fn read(&self) -> io::Result<Option<Stored>> {
        let file = match File::open(self.path()) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut text = Zeroizing::new(String::new());
        file.take(4096).read_to_string(&mut text)?;
        Ok(serde_json::from_str::<Stored>(&text).ok())
    }

    fn write(&self, stored: &Stored) -> io::Result<()> {
        let tmp = self.dir.join(format!("{}.new", self.name));
        let _ = std::fs::remove_file(&tmp);
        let mut file = open_private(&tmp, true)?;
        let text = Zeroizing::new(serde_json::to_string(stored).map_err(io::Error::other)?);
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, self.path())
    }

    fn remove(&self) -> io::Result<()> {
        match std::fs::remove_file(self.path()) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn valid(stored: Option<Stored>) -> Option<Stored> {
        stored.filter(|s| s.expires > now() && s.attempts < CODE_ATTEMPTS && PairingCode::parse(&s.code).is_some())
    }

    /// Issues a new code, valid [`CODE_LIFETIME`]; it replaces the code issued before (what `partnerit-core pair`
    /// does).
    pub fn issue(&self) -> io::Result<PairingCode> {
        self.locked(|| {
            let code = PairingCode::generate()?;
            self.write(&Stored { code: code.as_str().to_string(), expires: now() + CODE_LIFETIME.as_secs(), attempts: 0 })?;
            Ok(code)
        })
    }

    /// The valid code, if there is one.
    pub fn current(&self) -> io::Result<Option<PairingCode>> {
        self.locked(|| Ok(Self::valid(self.read()?).and_then(|s| PairingCode::parse(&s.code))))
    }

    /// The valid code of this file, or a new one when there is none: how a window on the core's computer gets the code
    /// without the person (the local transport). Used on [`CodeFile::automatic_in_dir`], so it never hands out the
    /// code a person was shown.
    pub fn current_or_issue(&self) -> io::Result<PairingCode> {
        if let Some(code) = self.current()? {
            return Ok(code);
        }
        self.issue()
    }

    /// Checks a window's proof against the valid codes of the directory: the person's, and with `automatic` the
    /// automatic one, which is not touched otherwise. With `counted` every checked
    /// code counts the attempt, which is written before the comparison, so handshakes running at once cannot try
    /// a code more than [`CODE_ATTEMPTS`] times, and a code whose last attempt was wrong is removed; without it the caller
    /// limits the attempts and a wrong one leaves the code as it is. A match removes the code it matched (the other stays).
    pub(crate) fn check(&self, automatic: bool, counted: bool, mut matches: impl FnMut(&PairingCode) -> bool) -> io::Result<CodeCheck> {
        self.locked(|| {
            let files = [self.sibling(CODE_FILE), self.sibling(AUTOMATIC_CODE_FILE)];
            let mut live = Vec::new();
            for file in &files[..if automatic { 2 } else { 1 }] {
                match Self::valid(file.read()?) {
                    Some(mut stored) => {
                        if counted {
                            stored.attempts += 1;
                            file.write(&stored)?;
                        }
                        live.push((file, stored));
                    }
                    None => file.remove()?,
                }
            }
            if live.is_empty() {
                return Ok(CodeCheck::NoCode);
            }
            for (file, stored) in &live {
                let code = PairingCode::parse(&stored.code).expect("checked by valid");
                if matches(&code) {
                    file.remove()?;
                    return Ok(CodeCheck::Matched);
                }
            }
            for (file, stored) in &live {
                if stored.attempts >= CODE_ATTEMPTS {
                    file.remove()?;
                }
            }
            Ok(CodeCheck::Wrong)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_sixteen_characters_of_eighty_random_bits() {
        let a = PairingCode::generate().unwrap();
        let b = PairingCode::generate().unwrap();
        assert_eq!(a.as_str().len(), CODE_LEN);
        assert!(a.as_str().bytes().all(|c| ALPHABET.contains(&c)));
        assert_ne!(a.as_str(), b.as_str());
        assert_eq!(format!("{a:?}"), "PairingCode(hidden)");
        let grouped = a.grouped();
        assert_eq!(grouped.len(), 19);
        assert_eq!(PairingCode::parse(&grouped.to_lowercase()).unwrap().as_str(), a.as_str(), "case and dashes do not matter");
        assert_eq!(PairingCode::parse("oooo iiii llll 0000").unwrap().as_str(), "0000111111110000");
        assert!(PairingCode::parse("UUUU-0000-0000-0000").is_none(), "U is not in the alphabet");
        assert!(PairingCode::parse("0000-0000-0000-000").is_none());
        assert!(PairingCode::parse("0000-0000-0000-00000").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn the_code_file_is_private_and_five_wrong_attempts_spend_the_code() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = CodeFile::in_dir(dir.path());
        assert!(file.current().unwrap().is_none());
        assert_eq!(file.check(true, true, |_| true).unwrap(), CodeCheck::NoCode);
        let code = file.issue().unwrap();
        assert_eq!(std::fs::metadata(file.path()).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(file.current_or_issue().unwrap().as_str(), code.as_str(), "a valid code is reused");
        for _ in 0..CODE_ATTEMPTS - 1 {
            assert_eq!(file.check(true, true, |_| false).unwrap(), CodeCheck::Wrong);
        }
        assert!(file.current().unwrap().is_some(), "four wrong attempts leave the code");
        assert_eq!(file.check(true, true, |_| false).unwrap(), CodeCheck::Wrong);
        assert!(!file.path().exists(), "the fifth spends it");
        assert_eq!(file.check(true, true, |_| true).unwrap(), CodeCheck::NoCode);

        // A proof that the caller limits by its source leaves the code to the person who holds it.
        file.issue().unwrap();
        for _ in 0..CODE_ATTEMPTS * 3 {
            assert_eq!(file.check(false, false, |_| false).unwrap(), CodeCheck::Wrong);
        }
        assert_eq!(file.check(false, false, |_| true).unwrap(), CodeCheck::Matched);

        let code = file.issue().unwrap();
        assert_eq!(file.check(true, true, |c| c.as_str() == code.as_str()).unwrap(), CodeCheck::Matched);
        assert_eq!(file.check(true, true, |_| true).unwrap(), CodeCheck::NoCode, "a code pairs once");
    }

    #[test]
    fn an_automatic_code_is_separate_from_the_one_a_person_holds() {
        let dir = tempfile::tempdir().unwrap();
        let person = CodeFile::in_dir(dir.path());
        let automatic = CodeFile::automatic_in_dir(dir.path());
        let shown = person.issue().unwrap();
        let auto = automatic.current_or_issue().unwrap();
        assert_ne!(shown.as_str(), auto.as_str(), "the automatic pairing does not take the person's code");
        assert_eq!(person.current().unwrap().unwrap().as_str(), shown.as_str());
        assert_eq!(automatic.current_or_issue().unwrap().as_str(), auto.as_str(), "a valid automatic code is reused");
        assert_eq!(person.check(false, true, |c| c.as_str() == auto.as_str()).unwrap(), CodeCheck::Wrong, "it is not looked at");
        assert_eq!(person.check(true, true, |c| c.as_str() == auto.as_str()).unwrap(), CodeCheck::Matched);
        assert!(automatic.current().unwrap().is_none(), "the automatic code is spent");
        assert_eq!(person.current().unwrap().unwrap().as_str(), shown.as_str(), "the person's code is untouched");
        assert_eq!(person.check(true, true, |c| c.as_str() == shown.as_str()).unwrap(), CodeCheck::Matched);
    }
}
