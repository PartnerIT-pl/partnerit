//! Append-only audit log with a SHA-256 hash chain.
//!
//! Every tool call, approval decision, lease event, session event, login event and secret detection is one record in a
//! local file. The records form a hash chain, so a missing, reordered or altered record is detected by [`verify`].
//!
//! **This is not tamper-proof.** The chain finds accidents and clumsy edits, and the head that the server holds
//! (see [`verify_against`]) finds records removed from the end. A user of the machine can still rewrite the whole file
//! with a consistent new chain; that is outside what this crate defends against (plan, "Protection limits").
//!
//! The predecessor is the plain-text log of `tmux.sh` (`log_event`, `init_log`). This log differs on purpose: it is
//! structured, chained and synced, it is one file per device and not one per terminal session, and, unlike the
//! predecessor, it never stores command output (only its size and line count), and a command refused because it holds
//! a secret is recorded by the rule that matched, not by its text. The text of other commands is stored: a command
//! that was sent, a command held for approval and a refused command that is not a secret (for example a login-shell
//! exit) are recorded as free text. All free text goes through a [`Redactor`] before it is hashed and written, so a
//! secret the redactor knows is replaced by a marker.
//!
//! # File format
//!
//! One JSON object per line, UTF-8, each line ended with a single `\n` (byte `0x0A`). Fields, in this order:
//! `v` (format version, 1), `seq` (starts at 1, no gaps), `prev` (hash of the previous record, lowercase hex),
//! `ts` (UTC, RFC 3339, `YYYY-MM-DDTHH:MM:SS.mmmZ`), `device`, `user`, `conversation`, `system`, `host`, `session`
//! (`null` when unknown), `kind`, `data` (object, keys sorted), `hash`. A log a core writes
//! ([`Writer::open_for_core`]) has `data.context.core` = `{instance, host, account}` in every record. A record of a session
//! (its `session` is the session's key) also has `data.context.server`, the server's host and port, and a `host` that is
//! the registry's host id when it is known ([`server`]); records written before 2026-12-16 have neither. A kind this crate has no variant for is read as [`Event::Unknown`];
//! parts of the application that write kinds of their own (`ssh_*`, `rdp_*`, `vnc_*`, `web_*`, ...) write
//! [`Event::Unknown`] too, and the writer redacts every string in it.
//!
//! # The hashed bytes
//!
//! Take the line without its `\n`. Its last 75 bytes are always the suffix `,"hash":"` (9 bytes), 64 lowercase hex
//! digits, `"}` (2 bytes). The record hash is the SHA-256 of **all bytes before that suffix**, written as lowercase hex.
//! Nothing is re-serialised: a verifier cuts the line at `len - 75`, hashes the left part and compares it with the 64
//! digits. It then reads the JSON only for `seq`, `prev`, `device` and `kind`. A string value cannot contain the suffix
//! because `"` is escaped inside JSON strings, so the cut is unambiguous.
//!
//! The first record has `prev` = hex SHA-256 of the ASCII text `partnerit-audit-genesis-v1:` followed by the device id (UTF-8).
//! Every later record has `prev` = the `hash` of the record before it. `seq` must be the previous `seq` plus one, and
//! `device` must not change inside a file.
//!
//! Worked example. The device is `device-fake-1`, so `prev` is the genesis value
//! `sha256("partnerit-audit-genesis-v1:device-fake-1")`. The record line (`\n` not shown) is:
//!
//! ```text
//! {"v":1,"seq":1,"prev":"8e34e6bcc32ee21dedb3b71f25a325d66c01bf083a7eebc7d89b1a34d8ddfa8c","ts":"2026-11-30T00:53:20.000Z","device":"device-fake-1","user":"user-fake","conversation":"conv-fake","system":"system-fake","host":"host-fake","session":"sess-fake","kind":"tool_call_started","data":{"arguments_summary":"uptime","call_id":"call-1","tool":"tmux_ssh_run"},"hash":"1530c8fb815fd4d0e6ac0c870fa77ab870ad69e18bfb5190f95df3fc267ee53d"}
//! ```
//!
//! The hashed bytes are the line up to and including `...,"tool":"tmux_ssh_run"}` (the closing brace of `data`), that
//! is everything before `,"hash":"1530...e53d"}`. In a shell:
//! `printf '%s' '<that text>' | sha256sum` prints `1530c8fb...7ee53d`. In Node: `createHash('sha256').update(body)`.
//! `tests/verify_chain.mjs` is a complete verifier in plain Node.
//!
//! # Torn tails and recovery
//!
//! A crash can leave a partial last line. [`Writer::open`] never rewrites or deletes bytes. Everything after the last
//! valid record that is not a valid record (the fragment) stays in the file. If it does not end with a newline, the
//! writer appends the two bytes `0x00 0x0A` (the NUL keeps a fragment that was cut exactly before its newline from
//! becoming a valid-looking record). Then it appends a `log_recovered` record whose `offset`, `length` and `sha256`
//! describe the fragment including that separator. The recovery record is chained like any other, so the chain stays
//! verifiable; [`verify`] skips a fragment only when the next record is a matching `log_recovered`. A fragment
//! without a recovery record is [`ProblemKind::TornTail`] (no newline at the end) or [`ProblemKind::Unparseable`].
//!
//! # Durability and locking
//!
//! Each call writes its records with one `write` under the lock that orders them, and one thread of the writer syncs the
//! file (`fdatasync`) outside that lock, once for all the records written meanwhile. There are two promises:
//!
//! - [`Writer::append`] returns when the record is **on disk**. This is the rule, and every approval record and every
//!   other decision of a person uses it, as do the tool calls (`tool_call_started` before the tool runs).
//! - [`Writer::append_written`] returns when the record is **written**, and its sync begins at once. The records an agent's hook waits
//!   for use it since 2026-12-26 (job-ir23), because one sync took up to 20 s on a loaded disk and the CLI's hook has a time limit:
//!   `agent_hook`, `agent_directory_changed`, `agent_launched` (guarded), `app_connection_refused`, and the `secret_detected` of an
//!   incident (its sink serves the hooks too; the incident store syncs a file of its own).
//!
//! What the second one gives away: a power cut or a crash of the system can lose the last records of these kinds, those whose sync
//! had not ended, although the agent already had its answer. They are at the end of the file, so the rest stays a valid
//! chain; the loss itself leaves no trace here. A crash of the process alone loses nothing written, and a record that is on disk has all
//! the ones before it on disk. A write that fails is an error for both, so nothing is allowed without its record. A sync that fails
//! is an error for every `append` that waits for it, and closes the log for later calls like a failed write (next section). On Windows the system lets a write to the file wait for a sync of it that is running, so there only the time
//! after the write is saved.
//!
//! The file is created with mode 0600 on Unix. On Windows no ACL is set: the file inherits the ACL of its directory, which
//! the application places in the per-user data directory. One writer per file: appends are serialised by a mutex, and a
//! second writer gets [`AuditError::Locked`]. On Unix the file carries an exclusive advisory lock (`flock`). A child process that is being started has a copy of the
//! descriptor between `fork` and `exec`, so the end of the writer (and an open that fails) unlocks explicitly, which ends the lock for every copy: the
//! next writer can open the file at once. On Windows the writer's handle shares the file for reading
//! only, so any other open for writing fails, while readers (the verification at the open, the audit view) still read
//! it: a byte-range lock there is mandatory and would refuse those reads too.
//!
//! # After a failed write or sync
//!
//! From the first failure on every call is refused with [`AuditError::Failed`], and the writer tries to go on (since 2026-12-26,
//! job-r8jq; before, only a restart helped). The thread that syncs does it, so no caller waits for the reading: some seconds
//! after the failure, then at growing intervals up to half a minute, and sooner when a record is to be written ([`Writer::append`] waits
//! up to a second for that attempt). One attempt does what opening does, on the file that is open, so its lock is never given up:
//!
//! 1. The path must still name this file, and the file must not be shorter than what was written.
//! 2. The chain is verified and must hold every record written before the failure. The first attempt after a failure reads the whole file. When that was
//!    well, the later ones read only what follows the last record known to be on disk, so a disk that stays full does not make a
//!    large log be read again and again.
//! 3. The file is synced.
//! 4. A torn line is described by `log_recovered` as at the open, and `log_resumed` ([`Event::LogResumed`]) says since when, why and
//!    how many calls were refused. Both must be written and synced; then calls are accepted again.
//!
//! A file that fails 1 or 2 is not continued: the calls stay refused ([`LogFailure::retrying`] is false) until the log is opened again, which
//! judges the file anew. After a failed sync a later one that succeeds says nothing about the earlier data (the system
//! reports such an error once and may drop what it could not write, while it still reads back). So `log_resumed` names those records
//! as unconfirmed, and an `append` that waited for one of them fails.
//!
//! A write that fails half way can leave whole records of a call that was refused: a record right before `log_resumed` (or its `log_recovered`)
//! does not prove that its action happened.
//!
//! # Secrets
//!
//! [`Writer::open`] requires a [`Redactor`]. Free-text fields (listed on the [`Event`] variants as "free text,
//! redacted") are redacted before hashing. For each hit the writer also appends an [`Event::SecretDetected`] with the
//! rule, field, position and length, never the matched text. Identifiers (user, conversation, system, host, session,
//! tool and call names) are not free text and are not redacted; callers must not put secrets into them.
//!
//! # Line limit
//!
//! A stored line, newline included, is at most [`MAX_LINE_LEN`] (1 MiB) bytes. [`Writer::append`] writes a longer record
//! shortened: the same kind and context, its long texts cut, and `data.oversized` with the `length` in bytes and the
//! `sha256` of the whole redacted data. It then returns [`AuditError::RecordTooLong`], so a caller that needs its record
//! as it gave it knows. All readers stop at the limit, so a damaged or
//! wrong file cannot make them allocate more; the verifier reports [`ProblemKind::LineTooLong`] and the writer
//! refuses to open such a file.
//!
//! # Reading
//!
//! [`RecordReader`] iterates over records with a [`Filter`] by conversation and session. It does not verify and does not
//! lock, so it can follow a log that is being written.

pub mod chain;
mod error;
mod lines;
mod model;
mod reader;
mod redact;
pub mod server;
mod verify;
mod writer;

pub use error::{AuditError, LogFailure};
pub use lines::MAX_LINE_LEN;
pub use model::{new_session_uid, ConversationId, Context, CoreContext, Event, HeldMenu, MenuChoice, MenuUnread, Outcome, Reach, Reached, Record, SecretFormat, SecretRoute};
pub use reader::{Filter, ReadError, ReadErrorKind, RecordReader};
pub use redact::{format_rfc3339_millis, Clock, Hit, Redacted, Redactor, SystemClock};
pub use verify::{verify, verify_against, Head, Problem, ProblemKind, VerifyError};
pub use writer::{blocking, Appended, Writer, WriterConfig};
