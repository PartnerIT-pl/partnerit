//! The rules of the front listener on Windows that need no Windows call: the names it uses, the account a server name
//! names, the messages of its hand-off pipe, the TLS alerts it refuses with, the security descriptors it writes and
//! the script with which an account registers the task that starts its core. Compiled on every system under test, so
//! these rules are checked on Linux too; the Windows calls are in [`super::windows`].

/// The Windows service. Its virtual account `NT SERVICE\PartnerITFront` is the front's identity.
pub const SERVICE_NAME: &str = "PartnerITFront";
pub const SERVICE_DISPLAY_NAME: &str = "PartnerIT front listener";
pub const SERVICE_DESCRIPTION: &str =
    "The WSS port of PartnerIT: hands each connection, untouched and still encrypted, to the core of the account its server name names. It sees no plaintext and holds no key.";
/// The service's virtual account.
pub const SERVICE_ACCOUNT: &str = "NT SERVICE\\PartnerITFront";
/// The inbound firewall rule, bound to the service's program.
pub const FIREWALL_RULE: &str = "PartnerIT front listener";

/// Where the front listens unless installed with another address. IPv4 only: on Windows `[::]` accepts IPv6 alone
/// (`IPV6_V6ONLY` is on by default there), and spike 9.0g measured IPv4.
pub const LISTEN: &str = "0.0.0.0:7443";

/// The front's named pipe: the cores of the accounts connect to it, and the front hands them their connections over it.
pub const PIPE: &str = r"\\.\pipe\partnerit-core-front";

/// What a core sends first on the pipe: the hand-off protocol it speaks.
pub const HELLO: &[u8] = b"partnerit-core-handoff 1";

/// The size of `WSAPROTOCOL_INFOW`, the description of a duplicated socket the front sends.
pub const PROTOCOL_INFO_LEN: usize = 628;

/// How long the front waits for an account's core after it ran the account's task. A core started by the task
/// registered within 0.5 s in every run of spike 9.0g; a task run while the account is signed out reports success
/// and starts nothing, so a core that has not come within this time is taken to have no interactive session to start in.
pub const CORE_START_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The task an account registers so that the front may start its core: `PartnerIT-core-<account>` in the root folder
/// of Task Scheduler (an account without elevation may register there). Task names are compared without case.
pub fn task_name(account: &str) -> String {
    format!("PartnerIT-core-{account}")
}

/// The account a server name names: its first label, when the name has at least two labels and that label could be a
/// local Windows account name (ASCII letters, digits, `_` and `-`, at most 20 characters, not starting with `-`).
/// Windows compares account names without case, so `User.jump` and `user.jump` name the same account.
pub fn account_of(server_name: &str) -> Option<&str> {
    let (account, jumphost) = server_name.split_once('.')?;
    let ok = !account.is_empty()
        && account.len() <= 20
        && !jumphost.is_empty()
        && !account.starts_with('-')
        && account.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    ok.then_some(account)
}

/// The SID of a service's virtual account `NT SERVICE\<name>`: `S-1-5-80-` and the SHA-1 of the upper-case service
/// name in UTF-16LE as five little-endian numbers. Windows derives it the same way, so a core knows the front's SID
/// whether or not the service is installed yet.
pub fn service_sid(name: &str) -> String {
    use sha1::{Digest, Sha1};
    let utf16: Vec<u8> = name.to_uppercase().encode_utf16().flat_map(u16::to_le_bytes).collect();
    let digest = Sha1::digest(&utf16);
    let parts: Vec<String> = digest.chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]).to_string()).collect();
    format!("S-1-5-80-{}", parts.join("-"))
}

/// The SID of the front's virtual account.
pub fn front_sid() -> String {
    service_sid(SERVICE_NAME)
}

/// The front's pipe, with `owner` (the front's own account) as its owner: the owner, SYSTEM and Administrators may do
/// anything; every signed-in account may read and write data and attributes, but not create an instance of the name
/// (`FILE_CREATE_PIPE_INSTANCE`, 0x4, is left out of 0x12018b), so no other account can serve it beside the front.
pub fn pipe_sddl(owner: &str) -> String {
    format!("O:{owner}D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12018b;;;AU)")
}

/// The folders `PartnerIT` and `PartnerIT\\core` under `%ProgramData%`, where the system's configuration file is
/// ([`crate::system_file`]): owned by Administrators, full for them and SYSTEM, readable by every account, nothing
/// inherited from `%ProgramData%` (which lets every account add files).
pub fn shared_dir_sddl() -> String {
    "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)".to_string()
}

/// The front's log directory under `%ProgramData%`: owned by Administrators, full for them and SYSTEM, the front's
/// account modify (it writes its log there), nobody else.
pub fn log_dir_sddl(front: &str) -> String {
    format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{front})")
}

/// The security descriptor of an account's task: the account, SYSTEM and Administrators full, the front read and
/// execute (`FRFX`), so the front may run the task and nothing more.
pub fn task_sddl(account: &str, front: &str) -> String {
    format!("D:(A;;FA;;;{account})(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;{front})")
}

/// The access entry a core whose WSS switch is set adds to its own process: `PROCESS_DUP_HANDLE` for the front, which
/// `WSADuplicateSocketW` needs to put a socket into the core.
pub fn dup_handle_ace(front: &str) -> String {
    format!("(A;;0x40;;;{front})")
}

/// A PowerShell string literal: single quotes, with a quote doubled.
fn ps_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The script with which the account registers its task, run by the core as the account (no elevation): the task is
/// deleted first and registered again, because registering over an existing task keeps its old security descriptor
/// (spike 9.0g). Principal: the account itself with its interactive token, so the task runs only while the account is
/// logged on and its core starts in the account's interactive session; never an S4U principal, which would start a core
/// in session 0 with the account's full administrator token. Action: `<exe> start`, which attaches to a running core
/// or starts one detached (out of the task's job object when the job allows it). One instance at a time, no time
/// limit, also on battery. The task's descriptor lets the front run it ([`task_sddl`]).
pub fn register_task_script(task: &str, exe: &str, front: &str) -> String {
    format!(
        r#"$ErrorActionPreference = 'Stop'
$name = {name}
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$sddl = 'D:(A;;FA;;;' + $id.User.Value + '){rest}'
$s = New-Object -ComObject Schedule.Service
$s.Connect()
$f = $s.GetFolder('\')
try {{ $f.DeleteTask($name, 0) }} catch {{ }}
$d = $s.NewTask(0)
$d.RegistrationInfo.Description = 'PartnerIT: starts this account''s core when the front listener receives a WSS connection for it'
$d.Principal.UserId = $id.Name
$d.Principal.LogonType = 3
$d.Principal.RunLevel = 0
$d.Settings.ExecutionTimeLimit = 'PT0S'
$d.Settings.DisallowStartIfOnBatteries = $false
$d.Settings.StopIfGoingOnBatteries = $false
$d.Settings.MultipleInstances = 2
$d.Settings.AllowDemandStart = $true
$a = $d.Actions.Create(0)
$a.Path = {exe}
$a.Arguments = 'start'
$f.RegisterTaskDefinition($name, $d, 6, $null, $null, 3, $sddl) | Out-Null
'registered'
"#,
        name = ps_literal(task),
        exe = ps_literal(exe),
        // The account's own entry is the script's (its SID is read there); the rest of the descriptor follows it.
        rest = task_sddl("X", front).trim_start_matches("D:(A;;FA;;;X)"),
    )
}

/// The script that deletes the account's task; it prints `deleted`, or `absent` when there was none.
pub fn delete_task_script(task: &str) -> String {
    format!(
        r#"$s = New-Object -ComObject Schedule.Service
$s.Connect()
try {{ $s.GetFolder('\').DeleteTask({name}, 0); 'deleted' }} catch {{ 'absent' }}
"#,
        name = ps_literal(task)
    )
}

/// A TLS fatal alert, sent in the clear before any handshake: the front holds no certificate, so this is all it can
/// answer with.
pub fn alert(description: u8) -> [u8; 7] {
    [21, 3, 3, 0, 2, 2, description]
}

/// `unrecognized_name` (RFC 6066): the front does not serve the account the server name names (unknown, or outside
/// the allowed group; the same answer for both, so the front does not tell which accounts exist).
pub const ALERT_UNRECOGNIZED_NAME: u8 = 112;
/// `access_denied`: the account has no interactive session the front could start its core in (it is not logged on).
pub const ALERT_ACCESS_DENIED: u8 = 49;
/// `handshake_failure`: no core of the account takes the connection: its WSS switch is off, it is not set up for WSS
/// (no task), or it did not take the socket.
pub const ALERT_HANDSHAKE_FAILURE: u8 = 40;

/// The front's message on the pipe that hands over a connection: `C`, the connection's number (8 bytes, little
/// endian) and the `WSAPROTOCOL_INFOW` of the socket duplicated into the core.
pub fn connection_message(id: u64, info: &[u8; PROTOCOL_INFO_LEN]) -> Vec<u8> {
    let mut m = Vec::with_capacity(1 + 8 + PROTOCOL_INFO_LEN);
    m.push(b'C');
    m.extend_from_slice(&id.to_le_bytes());
    m.extend_from_slice(info);
    m
}

/// The number and the socket description of a hand-off message; `None` for anything else.
pub fn parse_connection(m: &[u8]) -> Option<(u64, [u8; PROTOCOL_INFO_LEN])> {
    if m.len() != 1 + 8 + PROTOCOL_INFO_LEN || m[0] != b'C' {
        return None;
    }
    let id = u64::from_le_bytes(m[1..9].try_into().ok()?);
    Some((id, m[9..].try_into().ok()?))
}

/// The core's answer to a hand-off: `T` and the number when it took the socket, `F` and the number when it could not.
pub fn answer(id: u64, taken: bool) -> [u8; 9] {
    let mut a = [0u8; 9];
    a[0] = if taken { b'T' } else { b'F' };
    a[1..].copy_from_slice(&id.to_le_bytes());
    a
}

/// The core's answer about connection `id`: whether it took it. `None` when `m` is not about `id`: the late answer
/// about a connection the front stopped waiting for.
pub fn answered(m: &[u8], id: u64) -> Option<bool> {
    (m.len() == 9 && matches!(m[0], b'T' | b'F') && m[1..] == id.to_le_bytes()).then(|| m[0] == b'T')
}

/// How long the front waits for a core that connected to its pipe to say [`HELLO`].
pub const HELLO_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Links to the front's pipe whose hello is awaited, of one logon session and of all together. An account's programs run
/// in its own sessions, so one account does not use up the places of the others.
pub const PENDING_PER_SESSION: usize = 8;
pub const PENDING: usize = 256;

/// `usri2_acct_expires` of an account that never expires (`TIMEQ_FOREVER`).
const NEVER: u32 = u32::MAX;
/// `UF_ACCOUNTDISABLE`.
const DISABLED: u32 = 0x2;

/// Whether an account with these flags (`usri2_flags`) and this expiry (`usri2_acct_expires`, seconds since 1970) may
/// log in at `now`. A locked-out account may: strangers can lock an account out with wrong passwords, and a window
/// proves a key, not a password.
pub fn may_log_in(flags: u32, expires: u32, now: u64) -> bool {
    flags & DISABLED == 0 && (expires == NEVER || expires == 0 || u64::from(expires) > now)
}

/// The size at which the service starts a new log file; the one before is kept as `front.log.1`.
pub const LOG_SIZE: u64 = 10 * 1024 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_is_the_first_label_of_the_server_name_in_any_case() {
        assert_eq!(account_of("User.win11.example"), Some("User"));
        assert_eq!(account_of("op_2-x.jump"), Some("op_2-x"));
        assert_eq!(account_of("2op.jump"), Some("2op"), "Windows account names may start with a digit");
        for bad in ["operator", "operator.", ".jump", "-op.jump", "o p.jump", "o*.jump", "a\u{e9}.jump", "a\\b.jump"] {
            assert_eq!(account_of(bad), None, "{bad}");
        }
        assert_eq!(account_of(&format!("{}.jump", "a".repeat(21))), None);
        assert_eq!(account_of(&format!("{}.jump", "a".repeat(20))).map(str::len), Some(20));
    }

    #[test]
    fn a_service_sid_is_derived_from_the_service_name() {
        // Windows' own: NT SERVICE\TrustedInstaller.
        assert_eq!(service_sid("TrustedInstaller"), "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
        assert_eq!(service_sid("trustedinstaller"), service_sid("TrustedInstaller"), "the name is taken in upper case");
        assert!(front_sid().starts_with("S-1-5-80-"));
    }

    #[test]
    fn hand_off_messages_round_trip_and_reject_anything_else() {
        let mut info = [0u8; PROTOCOL_INFO_LEN];
        info[0] = 7;
        info[PROTOCOL_INFO_LEN - 1] = 9;
        let m = connection_message(42, &info);
        assert_eq!(parse_connection(&m), Some((42, info)));
        assert_eq!(parse_connection(&m[..m.len() - 1]), None);
        assert_eq!(parse_connection(HELLO), None);
        assert_eq!(answered(&answer(42, true), 42), Some(true));
        assert_eq!(answered(&answer(42, false), 42), Some(false));
        assert_eq!(answered(&answer(42, true), 43), None, "a late answer is not taken for the next connection's");
        assert_eq!(answered(b"", 42), None);
    }

    #[test]
    fn a_disabled_or_expired_account_may_not_log_in() {
        let now = 1_800_000_000;
        assert!(may_log_in(0x201, NEVER, now) && may_log_in(0x201, 0, now) && may_log_in(0x201, now as u32 + 1, now));
        assert!(!may_log_in(0x201 | DISABLED, NEVER, now), "disabled");
        assert!(!may_log_in(0x201, now as u32, now) && !may_log_in(0x201, 1, now), "expired");
        assert!(may_log_in(0x201 | 0x10, NEVER, now), "locked out by wrong passwords");
    }

    #[test]
    fn the_task_script_grants_the_front_read_and_execute_only_and_never_s4u() {
        let front = front_sid();
        let s = register_task_script(&task_name("User"), r"C:\Users\O'Brien\AppData\Local\Programs\PartnerIT\partnerit-core.exe", &front);
        assert!(s.contains("$name = 'PartnerIT-core-User'"));
        assert!(s.contains(r"$a.Path = 'C:\Users\O''Brien\AppData\Local\Programs\PartnerIT\partnerit-core.exe'"), "{s}");
        assert!(s.contains(&format!("+ ')(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;{front})'")), "{s}");
        assert!(s.contains("$d.Principal.LogonType = 3"), "interactive token");
        assert!(s.contains("RegisterTaskDefinition($name, $d, 6, $null, $null, 3, $sddl)"));
        assert!(s.find("DeleteTask").unwrap() < s.find("RegisterTaskDefinition").unwrap(), "deleted before it is registered again");
        assert!(delete_task_script("PartnerIT-core-User").contains("DeleteTask('PartnerIT-core-User', 0)"));
    }

    #[test]
    fn descriptors_name_the_front() {
        assert_eq!(task_sddl("S-1-5-21-1", "S-1-5-80-2"), "D:(A;;FA;;;S-1-5-21-1)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;S-1-5-80-2)");
        assert!(pipe_sddl("S-1-5-80-2").starts_with("O:S-1-5-80-2D:P"));
        assert!(!pipe_sddl("x").contains(";;GA;;;AU"), "other accounts may not create pipe instances");
        assert_eq!(dup_handle_ace("S-1-5-80-2"), "(A;;0x40;;;S-1-5-80-2)");
        assert_eq!(alert(ALERT_UNRECOGNIZED_NAME), [21, 3, 3, 0, 2, 2, 112]);
    }
}
